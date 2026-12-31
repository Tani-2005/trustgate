import { createHash, timingSafeEqual } from "node:crypto";

/**
 * Genesis prev_hash constant for the first audit_log row in a tenant's chain.
 */
export const GENESIS_PREV_HASH = "0".repeat(64);

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonArray;
export interface JsonObject {
  [key: string]: JsonValue;
}
export type JsonArray = JsonValue[];

export interface AuditHashInput {
  readonly tenant_id: string;
  readonly seq: number;
  readonly id: string;
  readonly ts: string;
  readonly actor: string;
  readonly action: string;
  readonly entity: string;
  readonly entity_id: string;
  readonly metadata_json: JsonObject;
  readonly prev_hash: string;
}

export interface AuditLogEntry extends AuditHashInput {
  readonly hash: string;
}

export interface CreateAuditEntryParams {
  readonly tenant_id: string;
  readonly id: string;
  readonly ts?: string;
  readonly actor: string;
  readonly action: string;
  readonly entity: string;
  readonly entity_id: string;
  readonly metadata_json?: JsonObject;
}

export interface VerifyAuditChainOptions {
  readonly expectedTenantId?: string;
  readonly expectedStartSeq?: number;
  readonly expectedInitialPrevHash?: string;
}

export type AuditVerifyFailureReason =
  | "invalid_format"
  | "tenant_mismatch"
  | "seq_gap"
  | "prev_hash_mismatch"
  | "hash_mismatch";

export interface AuditVerifyResult {
  readonly valid: boolean;
  readonly checked_count: number;
  readonly broken_at_index: number | null;
  readonly broken_id: string | null;
  readonly expected_prev_hash: string | null;
  readonly actual_prev_hash: string | null;
  readonly expected_hash: string | null;
  readonly actual_hash: string | null;
  readonly reason: AuditVerifyFailureReason | null;
}

function normalizeForCanonicalJson(value: unknown): unknown {
  if (value === null) {
    return null;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Canonical JSON cannot serialize NaN or Infinity.");
    }
    // Normalize -0 to 0 for cross-engine determinism.
    return Object.is(value, -0) ? 0 : value;
  }
  if (typeof value === "string" || typeof value === "boolean") {
    return value;
  }
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new TypeError("Canonical JSON cannot serialize an invalid Date.");
    }
    return value.toISOString();
  }
  if (Array.isArray(value)) {
    return value.map((item) =>
      item === undefined ? null : normalizeForCanonicalJson(item),
    );
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const sortedKeys = Object.keys(record).sort();
    const out: Record<string, unknown> = {};
    for (const key of sortedKeys) {
      const prop = record[key];
      if (prop !== undefined) {
        out[key] = normalizeForCanonicalJson(prop);
      }
    }
    return out;
  }
  throw new TypeError(`Canonical JSON cannot serialize type: ${typeof value}`);
}

/**
 * Deterministic canonical JSON serialization (recursively sorted object keys,
 * undefined object properties omitted, invalid numbers rejected).
 */
export function canonicalizeJson(value: unknown): string {
  return JSON.stringify(normalizeForCanonicalJson(value));
}

/**
 * Normalizes an ISO-8601 timestamp string to UTC millisecond precision.
 */
function normalizeTimestamp(ts: string): string {
  const parsed = new Date(ts);
  if (Number.isNaN(parsed.getTime())) {
    throw new TypeError(`Invalid ISO-8601 timestamp: ${ts}`);
  }
  return parsed.toISOString();
}

/**
 * Computes the canonical SHA-256 hex digest over an audit log payload.
 */
export function computeAuditHash(input: AuditHashInput): string {
  const canonicalPayload = canonicalizeJson({
    action: input.action,
    actor: input.actor,
    entity: input.entity,
    entity_id: input.entity_id,
    id: input.id,
    metadata_json: input.metadata_json,
    prev_hash: input.prev_hash,
    seq: input.seq,
    tenant_id: input.tenant_id,
    ts: normalizeTimestamp(input.ts),
  });
  return createHash("sha256").update(canonicalPayload, "utf8").digest("hex");
}

function hashesEqual(a: string, b: string): boolean {
  if (!SHA256_HEX_RE.test(a) || !SHA256_HEX_RE.test(b)) {
    return false;
  }
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

/**
 * Creates a frozen, hash-linked AuditLogEntry appended after prevEntry (or genesis).
 */
export function createAuditEntry(
  params: CreateAuditEntryParams,
  prevEntry?: AuditLogEntry | null,
): AuditLogEntry {
  const tenant_id = params.tenant_id;
  if (!tenant_id.trim()) {
    throw new Error("Audit entry requires a non-empty tenant_id.");
  }
  if (prevEntry && prevEntry.tenant_id !== tenant_id) {
    throw new Error(
      `Cannot link audit entry for tenant "${tenant_id}" to previous entry from tenant "${prevEntry.tenant_id}".`,
    );
  }

  const seq = prevEntry ? prevEntry.seq + 1 : 1;
  const prev_hash = prevEntry ? prevEntry.hash : GENESIS_PREV_HASH;
  const ts = normalizeTimestamp(params.ts ?? new Date().toISOString());
  const metadata_json = (
    JSON.parse(canonicalizeJson(params.metadata_json ?? {})) as JsonObject
  );

  const hashInput: AuditHashInput = {
    tenant_id,
    seq,
    id: params.id,
    ts,
    actor: params.actor,
    action: params.action,
    entity: params.entity,
    entity_id: params.entity_id,
    metadata_json,
    prev_hash,
  };

  const hash = computeAuditHash(hashInput);

  return Object.freeze({
    ...hashInput,
    metadata_json: Object.freeze(metadata_json),
    hash,
  });
}

/**
 * Verifies a tenant's audit hash chain end-to-end.
 * Detects modified fields, altered hashes, broken prev_hash links,
 * deleted/reordered entries (seq gaps), and cross-tenant mixing.
 */
export function verifyAuditChain(
  entries: readonly AuditLogEntry[],
  options: VerifyAuditChainOptions = {},
): AuditVerifyResult {
  if (entries.length === 0) {
    return {
      valid: true,
      checked_count: 0,
      broken_at_index: null,
      broken_id: null,
      expected_prev_hash: null,
      actual_prev_hash: null,
      expected_hash: null,
      actual_hash: null,
      reason: null,
    };
  }

  let expectedTenantId = options.expectedTenantId ?? entries[0]?.tenant_id;
  let expectedSeq = options.expectedStartSeq ?? 1;
  let expectedPrevHash = options.expectedInitialPrevHash ?? GENESIS_PREV_HASH;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (!entry) {
      return {
        valid: false,
        checked_count: i,
        broken_at_index: i,
        broken_id: null,
        expected_prev_hash: expectedPrevHash,
        actual_prev_hash: null,
        expected_hash: null,
        actual_hash: null,
        reason: "invalid_format",
      };
    }

    if (
      !entry.tenant_id ||
      !entry.id ||
      !Number.isInteger(entry.seq) ||
      !SHA256_HEX_RE.test(entry.prev_hash) ||
      !SHA256_HEX_RE.test(entry.hash)
    ) {
      return {
        valid: false,
        checked_count: i,
        broken_at_index: i,
        broken_id: entry.id ?? null,
        expected_prev_hash: expectedPrevHash,
        actual_prev_hash: entry.prev_hash ?? null,
        expected_hash: null,
        actual_hash: entry.hash ?? null,
        reason: "invalid_format",
      };
    }

    if (expectedTenantId && entry.tenant_id !== expectedTenantId) {
      return {
        valid: false,
        checked_count: i,
        broken_at_index: i,
        broken_id: entry.id,
        expected_prev_hash: expectedPrevHash,
        actual_prev_hash: entry.prev_hash,
        expected_hash: null,
        actual_hash: entry.hash,
        reason: "tenant_mismatch",
      };
    }
    expectedTenantId = entry.tenant_id;

    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        checked_count: i,
        broken_at_index: i,
        broken_id: entry.id,
        expected_prev_hash: expectedPrevHash,
        actual_prev_hash: entry.prev_hash,
        expected_hash: null,
        actual_hash: entry.hash,
        reason: "seq_gap",
      };
    }

    if (!hashesEqual(entry.prev_hash, expectedPrevHash)) {
      return {
        valid: false,
        checked_count: i,
        broken_at_index: i,
        broken_id: entry.id,
        expected_prev_hash: expectedPrevHash,
        actual_prev_hash: entry.prev_hash,
        expected_hash: null,
        actual_hash: entry.hash,
        reason: "prev_hash_mismatch",
      };
    }

    let recomputedHash: string;
    try {
      recomputedHash = computeAuditHash({
        tenant_id: entry.tenant_id,
        seq: entry.seq,
        id: entry.id,
        ts: entry.ts,
        actor: entry.actor,
        action: entry.action,
        entity: entry.entity,
        entity_id: entry.entity_id,
        metadata_json: entry.metadata_json,
        prev_hash: entry.prev_hash,
      });
    } catch {
      return {
        valid: false,
        checked_count: i,
        broken_at_index: i,
        broken_id: entry.id,
        expected_prev_hash: expectedPrevHash,
        actual_prev_hash: entry.prev_hash,
        expected_hash: null,
        actual_hash: entry.hash,
        reason: "invalid_format",
      };
    }

    if (!hashesEqual(recomputedHash, entry.hash)) {
      return {
        valid: false,
        checked_count: i,
        broken_at_index: i,
        broken_id: entry.id,
        expected_prev_hash: expectedPrevHash,
        actual_prev_hash: entry.prev_hash,
        expected_hash: recomputedHash,
        actual_hash: entry.hash,
        reason: "hash_mismatch",
      };
    }

    expectedSeq += 1;
    expectedPrevHash = entry.hash;
  }

  return {
    valid: true,
    checked_count: entries.length,
    broken_at_index: null,
    broken_id: null,
    expected_prev_hash: null,
    actual_prev_hash: null,
    expected_hash: null,
    actual_hash: null,
    reason: null,
  };
}

/**
 * UAT/test-only helper: returns a shallow-copied chain with one row modified
 * without mutating the original array or frozen entry object.
 */
export function tamperAuditEntry(
  entries: readonly AuditLogEntry[],
  targetId: string,
  patch: Partial<AuditLogEntry>,
): AuditLogEntry[] {
  return entries.map((entry) =>
    entry.id === targetId ? { ...entry, ...patch } : entry,
  );
}
