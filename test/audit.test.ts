import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  GENESIS_PREV_HASH,
  canonicalizeJson,
  createAuditEntry,
  tamperAuditEntry,
  verifyAuditChain,
  type AuditLogEntry,
} from "../src/audit.ts";

function buildSampleChain(): AuditLogEntry[] {
  const e1 = createAuditEntry({
    tenant_id: "bank-001",
    id: "aud-1",
    ts: "2026-12-31T04:00:00Z",
    actor: "officer-01",
    action: "consent.granted",
    entity: "consent",
    entity_id: "C-5006",
    metadata_json: {
      channel: "otp",
      nested: { b: 2, a: 1 },
      notice_version: "v1.4-en",
    },
  });
  const e2 = createAuditEntry(
    {
      tenant_id: "bank-001",
      id: "aud-2",
      ts: "2026-12-31T04:05:00.000Z",
      actor: "customer-100234",
      action: "consent.withdrawn",
      entity: "consent",
      entity_id: "C-5001",
      metadata_json: { new_cache_epoch: 2, reason: "user_request" },
    },
    e1,
  );
  const e3 = createAuditEntry(
    {
      tenant_id: "bank-001",
      id: "aud-3",
      ts: "2026-12-31T04:05:01Z",
      actor: "system",
      action: "erasure.requested",
      entity: "erasure_task",
      entity_id: "et-1",
      metadata_json: { consent_id: "C-5001" },
    },
    e2,
  );
  return [e1, e2, e3];
}

describe("canonicalizeJson", () => {
  it("sorts nested object keys deterministically and omits undefined", () => {
    const a = canonicalizeJson({
      z: 1,
      a: { d: true, b: [3, 2, 1], drop: undefined },
    });
    const b = canonicalizeJson({
      a: { b: [3, 2, 1], d: true },
      z: 1,
    });
    assert.equal(a, b);
    assert.equal(a, '{"a":{"b":[3,2,1],"d":true},"z":1}');
  });

  it("normalizes Date instances and -0", () => {
    const s = canonicalizeJson({
      ts: new Date("2026-12-31T04:00:00Z"),
      zero: -0,
    });
    assert.equal(s, '{"ts":"2026-12-31T04:00:00.000Z","zero":0}');
  });

  it("rejects NaN and Infinity", () => {
    assert.throws(() => canonicalizeJson({ x: Number.NaN }), TypeError);
    assert.throws(() => canonicalizeJson({ x: Number.POSITIVE_INFINITY }), TypeError);
  });
});

describe("audit hash chain", () => {
  it("verifies empty chain cleanly", () => {
    const res = verifyAuditChain([]);
    assert.equal(res.valid, true);
    assert.equal(res.checked_count, 0);
    assert.equal(res.broken_at_index, null);
  });

  it("creates frozen hash-linked entries starting at genesis", () => {
    const chain = buildSampleChain();
    assert.equal(chain[0]?.prev_hash, GENESIS_PREV_HASH);
    assert.equal(chain[1]?.prev_hash, chain[0]?.hash);
    assert.equal(chain[2]?.prev_hash, chain[1]?.hash);
    assert.equal(Object.isFrozen(chain[0]), true);

    const res = verifyAuditChain(chain, { expectedTenantId: "bank-001" });
    assert.equal(res.valid, true);
    assert.equal(res.checked_count, 3);
    assert.equal(res.reason, null);
  });

  it("rejects linking across different tenants", () => {
    const [e1] = buildSampleChain();
    assert.throws(() =>
      createAuditEntry(
        {
          tenant_id: "bank-999",
          id: "aud-x",
          actor: "attacker",
          action: "consent.granted",
          entity: "consent",
          entity_id: "C-9999",
        },
        e1,
      ),
    );
  });

  it("detects tampered action field and identifies the broken row", () => {
    const chain = buildSampleChain();
    const tampered = tamperAuditEntry(chain, "aud-2", {
      action: "consent.approved",
    });
    const res = verifyAuditChain(tampered);
    assert.equal(res.valid, false);
    assert.equal(res.broken_at_index, 1);
    assert.equal(res.broken_id, "aud-2");
    assert.equal(res.reason, "hash_mismatch");
    assert.ok(res.expected_hash && res.actual_hash);
    assert.notEqual(res.expected_hash, res.actual_hash);
  });

  it("detects tampered metadata_json", () => {
    const chain = buildSampleChain();
    const tampered = tamperAuditEntry(chain, "aud-1", {
      metadata_json: { channel: "whatsapp", notice_version: "v1.4-en" },
    });
    const res = verifyAuditChain(tampered);
    assert.equal(res.valid, false);
    assert.equal(res.broken_at_index, 0);
    assert.equal(res.broken_id, "aud-1");
    assert.equal(res.reason, "hash_mismatch");
  });

  it("detects tampered timestamp", () => {
    const chain = buildSampleChain();
    const tampered = tamperAuditEntry(chain, "aud-3", {
      ts: "2026-12-31T05:00:00.000Z",
    });
    const res = verifyAuditChain(tampered);
    assert.equal(res.valid, false);
    assert.equal(res.broken_id, "aud-3");
    assert.equal(res.reason, "hash_mismatch");
  });

  it("detects broken prev_hash link even if entry is otherwise valid", () => {
    const chain = buildSampleChain();
    const tampered = tamperAuditEntry(chain, "aud-2", {
      prev_hash: "a".repeat(64),
    });
    const res = verifyAuditChain(tampered);
    assert.equal(res.valid, false);
    assert.equal(res.broken_id, "aud-2");
    assert.equal(res.reason, "prev_hash_mismatch");
  });

  it("detects deleted middle entry as seq_gap", () => {
    const chain = buildSampleChain();
    const withoutMiddle = [chain[0]!, chain[2]!];
    const res = verifyAuditChain(withoutMiddle);
    assert.equal(res.valid, false);
    assert.equal(res.broken_at_index, 1);
    assert.equal(res.broken_id, "aud-3");
    assert.equal(res.reason, "seq_gap");
  });

  it("detects cross-tenant mismatch", () => {
    const chain = buildSampleChain();
    const res = verifyAuditChain(chain, { expectedTenantId: "bank-002" });
    assert.equal(res.valid, false);
    assert.equal(res.broken_at_index, 0);
    assert.equal(res.reason, "tenant_mismatch");
  });

  it("detects malformed hash format", () => {
    const chain = buildSampleChain();
    const tampered = tamperAuditEntry(chain, "aud-1", { hash: "not-a-hash" });
    const res = verifyAuditChain(tampered);
    assert.equal(res.valid, false);
    assert.equal(res.reason, "invalid_format");
  });
});
