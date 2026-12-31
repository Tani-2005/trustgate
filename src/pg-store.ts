import {
  GENESIS_PREV_HASH,
  createAuditEntry,
  verifyAuditChain,
  type AuditLogEntry,
  type AuditVerifyResult,
  type JsonObject,
} from "./audit.ts";
import { formatConsentCheckCacheKey, TrustGateError } from "./store.ts";
import type {
  ConsentCheckResponse,
  ConsentRecordView,
  NoticeView,
  SupportedLanguage,
} from "./types.ts";

/**
 * Minimal structural interface matching `pg`'s Pool / PoolClient so TrustGate
 * stays zero-dependency by default while supporting real PostgreSQL 16 via
 * `import("pg")` or any compatible test fake.
 */
export interface PgQueryResult<Row = Record<string, unknown>> {
  readonly rows: readonly Row[];
  readonly rowCount: number | null;
}

export interface PgClientLike {
  query<Row = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PgQueryResult<Row>>;
  release?: () => void;
}

export interface PgPoolLike {
  query<Row = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PgQueryResult<Row>>;
  connect(): Promise<PgClientLike>;
  end?: () => Promise<void>;
}

/**
 * Runs a callback inside a PostgreSQL transaction with transaction-local
 * Row-Level Security tenant context (`SET LOCAL app.tenant_id`).
 * Fails closed if tenantId is blank or any query throws (always issues ROLLBACK).
 */
export async function withTenantTransaction<T>(
  pool: PgPoolLike,
  tenantId: string,
  fn: (client: PgClientLike) => Promise<T>,
): Promise<T> {
  const trimmed = tenantId.trim();
  if (!trimmed) {
    throw new TrustGateError(401, "missing_tenant", "Tenant context is required.");
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [trimmed]);
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    try {
      await client.query("ROLLBACK");
    } catch {
      // Preserve the original failure.
    }
    throw err;
  } finally {
    client.release?.();
  }
}

/**
 * PostgreSQL-backed adapter enforcing TrustGate's hot-path invariants:
 * - Fail-closed tenant-scoped RLS transactions (`app.tenant_id`)
 * - Epoch-keyed check cache (`chk:{tenant_id}:{principal_id}:{purpose_code}:{epoch}`)
 * - Synchronous `cache_epoch` increment inside the withdrawal transaction
 * - Canonical SHA-256 hash-chain append & end-to-end verification
 */
export class PostgresTrustGateAdapter {
  private readonly pool: PgPoolLike;
  private readonly checkCache = new Map<string, ConsentCheckResponse>();
  private readonly now: () => Date;

  constructor(pool: PgPoolLike, options?: { readonly now?: () => Date }) {
    this.pool = pool;
    this.now = options?.now ?? (() => new Date());
  }

  async getCurrentNotice(
    tenantId: string,
    purposeCode: string,
    lang: SupportedLanguage = "en",
  ): Promise<NoticeView> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<{
        id: string;
        purpose_code: string;
        version: string;
        language: SupportedLanguage;
        content: string;
        content_hash: string;
        effective_from: string | Date;
      }>(
        `SELECT n.id, p.code AS purpose_code, n.version, n.language, n.content,
                n.content_hash, n.effective_from
         FROM notice n
         JOIN purpose p ON p.tenant_id = n.tenant_id AND p.id = n.purpose_id
         WHERE p.code = $1 AND n.superseded_at IS NULL
           AND (n.language = $2 OR n.language = 'en')
         ORDER BY (n.language = $2) DESC, n.effective_from DESC
         LIMIT 1`,
        [purposeCode.trim().toUpperCase(), lang],
      );
      const row = res.rows[0];
      if (!row) {
        throw new TrustGateError(
          404,
          "notice_not_found",
          `No active notice for purpose "${purposeCode}".`,
        );
      }
      return {
        id: row.id,
        purpose_code: row.purpose_code,
        version: row.version,
        language: row.language,
        content: row.content,
        content_hash: row.content_hash,
        effective_from:
          row.effective_from instanceof Date
            ? row.effective_from.toISOString()
            : new Date(row.effective_from).toISOString(),
      };
    });
  }

  /**
   * Fail-closed hot-path check against PostgreSQL with epoch-keyed caching.
   * On any database error, returns `allowed: false` (`reason: "service_unavailable"`).
   */
  async checkConsent(
    tenantId: string,
    principalIdOrCbs: string,
    purposeCode: string,
  ): Promise<{ readonly statusCode: 200 | 503; readonly body: ConsentCheckResponse }> {
    const checked_at = this.now().toISOString();
    const upperPurpose = purposeCode.trim().toUpperCase();

    try {
      return await withTenantTransaction(this.pool, tenantId, async (client) => {
        const purposeRes = await client.query<{ id: string; legal_basis: string }>(
          `SELECT id, legal_basis FROM purpose WHERE code = $1 LIMIT 1`,
          [upperPurpose],
        );
        const purpose = purposeRes.rows[0];
        if (!purpose) {
          return {
            statusCode: 200 as const,
            body: {
              allowed: false,
              basis: "consent" as const,
              consent_id: null,
              notice_version: null,
              reason: "unknown_purpose",
              checked_at,
            },
          };
        }

        if (purpose.legal_basis === "legal_obligation") {
          return {
            statusCode: 200 as const,
            body: {
              allowed: true,
              basis: "legal_obligation" as const,
              consent_id: null,
              notice_version: null,
              reason: null,
              checked_at,
            },
          };
        }

        const principalRes = await client.query<{ id: string; cache_epoch: string | number }>(
          `SELECT id, cache_epoch FROM data_principal
           WHERE id = $1 OR cbs_customer_id = $1 LIMIT 1`,
          [principalIdOrCbs],
        );
        const principal = principalRes.rows[0];
        if (!principal) {
          return {
            statusCode: 200 as const,
            body: {
              allowed: false,
              basis: "consent" as const,
              consent_id: null,
              notice_version: null,
              reason: "principal_not_found",
              checked_at,
            },
          };
        }

        const epoch = Number(principal.cache_epoch);
        const cacheKey = formatConsentCheckCacheKey(
          tenantId,
          principal.id,
          upperPurpose,
          epoch,
        );
        const cached = this.checkCache.get(cacheKey);
        if (cached) {
          return { statusCode: 200 as const, body: { ...cached, checked_at } };
        }

        const consentRes = await client.query<{
          id: string;
          status: string;
          version: string;
          expires_at: string | Date | null;
        }>(
          `SELECT c.id, c.status, n.version, c.expires_at
           FROM consent c
           JOIN notice n ON n.tenant_id = c.tenant_id AND n.id = c.notice_id
           WHERE c.principal_id = $1 AND c.purpose_id = $2
           ORDER BY (c.status = 'active') DESC, c.updated_at DESC
           LIMIT 1`,
          [principal.id, purpose.id],
        );
        const row = consentRes.rows[0];
        const notExpired =
          row !== undefined &&
          (row.expires_at === null ||
            new Date(row.expires_at).getTime() > this.now().getTime());

        const response: ConsentCheckResponse =
          row && row.status === "active" && notExpired
            ? {
                allowed: true,
                basis: "consent",
                consent_id: row.id,
                notice_version: row.version,
                reason: null,
                checked_at,
              }
            : {
                allowed: false,
                basis: "consent",
                consent_id: null,
                notice_version: null,
                reason: row ? `consent_${row.status}` : "consent_missing",
                checked_at,
              };

        this.checkCache.set(cacheKey, response);
        return { statusCode: 200 as const, body: response };
      });
    } catch (err) {
      if (err instanceof TrustGateError && (err.statusCode === 401 || err.statusCode === 403)) {
        throw err;
      }
      return {
        statusCode: 503,
        body: {
          allowed: false,
          basis: "consent",
          consent_id: null,
          notice_version: null,
          reason: "service_unavailable",
          checked_at,
        },
      };
    }
  }

  /**
   * Withdraws an active consent, synchronously bumps `data_principal.cache_epoch`,
   * enqueues `consent.withdrawn` + `erasure.requested` in `outbox_event`, and
   * appends an immutable hash-linked `audit_log` row — all inside one transaction.
   */
  async withdrawConsentAtomic(
    tenantId: string,
    consentId: string,
    actor: string,
    erasureTaskId: string,
    auditEntryId: string,
  ): Promise<{ readonly consent: ConsentRecordView; readonly newEpoch: number }> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const nowIso = this.now().toISOString();
      const updatedRes = await client.query<{
        id: string;
        principal_id: string;
        purpose_id: string;
        purpose_code: string;
        purpose_title: string;
        channel: ConsentRecordView["channel"];
        source: ConsentRecordView["source"];
        cm_artefact_ref: string | null;
        supersedes_consent_id: string | null;
        notice_version: string;
        granted_at: string | Date | null;
        withdrawn_at: string | Date | null;
        expires_at: string | Date | null;
        notification_flagged: boolean;
      }>(
        `UPDATE consent c
         SET status = 'withdrawn', withdrawn_at = $2
         FROM purpose p, notice n
         WHERE c.id = $1
           AND p.tenant_id = c.tenant_id AND p.id = c.purpose_id
           AND n.tenant_id = c.tenant_id AND n.id = c.notice_id
         RETURNING c.id, c.principal_id, c.purpose_id, p.code AS purpose_code,
                   p.title AS purpose_title, c.channel, c.source, c.cm_artefact_ref,
                   c.supersedes_consent_id, n.version AS notice_version,
                   c.granted_at, c.withdrawn_at, c.expires_at, c.notification_flagged`,
        [consentId, nowIso],
      );
      const row = updatedRes.rows[0];
      if (!row) {
        throw new TrustGateError(404, "consent_not_found", `Consent "${consentId}" not found.`);
      }

      const epochRes = await client.query<{ cache_epoch: string | number }>(
        `UPDATE data_principal SET cache_epoch = cache_epoch + 1
         WHERE id = $1 RETURNING cache_epoch`,
        [row.principal_id],
      );
      const newEpoch = Number(epochRes.rows[0]?.cache_epoch ?? 0);

      await client.query(
        `INSERT INTO erasure_task (id, tenant_id, principal_id, consent_id, status)
         VALUES ($1, $2, $3, $4, 'pending')`,
        [erasureTaskId, tenantId, row.principal_id, row.id],
      );

      await client.query(
        `INSERT INTO outbox_event (tenant_id, topic, aggregate_type, aggregate_id, payload_json)
         VALUES ($1, 'consent.withdrawn', 'consent', $2, $3::jsonb)`,
        [
          tenantId,
          row.id,
          JSON.stringify({ consent_id: row.id, principal_id: row.principal_id, new_epoch: newEpoch }),
        ],
      );

      await this.appendAuditInTx(client, tenantId, {
        id: auditEntryId,
        actor,
        action: "consent.withdrawn",
        entity: "consent",
        entity_id: row.id,
        metadata_json: { new_cache_epoch: newEpoch, purpose_code: row.purpose_code },
        ts: nowIso,
      });

      const toIso = (v: string | Date | null): string | null =>
        v === null ? null : v instanceof Date ? v.toISOString() : new Date(v).toISOString();

      return {
        newEpoch,
        consent: {
          id: row.id,
          purpose_code: row.purpose_code,
          purpose_title: row.purpose_title,
          status: "withdrawn",
          channel: row.channel,
          source: row.source,
          cm_artefact_ref: row.cm_artefact_ref,
          supersedes_consent_id: row.supersedes_consent_id,
          notice_version: row.notice_version,
          granted_at: toIso(row.granted_at),
          withdrawn_at: toIso(row.withdrawn_at),
          expires_at: toIso(row.expires_at),
          notification_flagged: row.notification_flagged,
        },
      };
    });
  }

  private async appendAuditInTx(
    client: PgClientLike,
    tenantId: string,
    params: {
      readonly id: string;
      readonly actor: string;
      readonly action: string;
      readonly entity: string;
      readonly entity_id: string;
      readonly metadata_json: JsonObject;
      readonly ts: string;
    },
  ): Promise<AuditLogEntry> {
    const prevRes = await client.query<{
      seq: string | number;
      id: string;
      tenant_id: string;
      ts: string | Date;
      actor: string;
      action: string;
      entity: string;
      entity_id: string;
      metadata_json: JsonObject;
      prev_hash: string;
      hash: string;
    }>(
      `SELECT seq, id, tenant_id, ts, actor, action, entity, entity_id,
              metadata_json, prev_hash, hash
       FROM audit_log ORDER BY seq DESC LIMIT 1`,
    );
    const prevRow = prevRes.rows[0];
    const prevEntry: AuditLogEntry | null = prevRow
      ? {
          seq: Number(prevRow.seq),
          id: prevRow.id,
          tenant_id: prevRow.tenant_id,
          ts:
            prevRow.ts instanceof Date
              ? prevRow.ts.toISOString()
              : new Date(prevRow.ts).toISOString(),
          actor: prevRow.actor,
          action: prevRow.action,
          entity: prevRow.entity,
          entity_id: prevRow.entity_id,
          metadata_json: prevRow.metadata_json,
          prev_hash: prevRow.prev_hash,
          hash: prevRow.hash,
        }
      : null;

    const entry = createAuditEntry({ ...params, tenant_id: tenantId }, prevEntry);
    await client.query(
      `INSERT INTO audit_log
         (seq, id, tenant_id, ts, actor, action, entity, entity_id, metadata_json, prev_hash, hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11)`,
      [
        entry.seq,
        entry.id,
        entry.tenant_id,
        entry.ts,
        entry.actor,
        entry.action,
        entry.entity,
        entry.entity_id,
        JSON.stringify(entry.metadata_json),
        entry.prev_hash,
        entry.hash,
      ],
    );
    return entry;
  }

  async verifyAuditChain(tenantId: string): Promise<AuditVerifyResult> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<{
        seq: string | number;
        id: string;
        tenant_id: string;
        ts: string | Date;
        actor: string;
        action: string;
        entity: string;
        entity_id: string;
        metadata_json: JsonObject;
        prev_hash: string;
        hash: string;
      }>(
        `SELECT seq, id, tenant_id, ts, actor, action, entity, entity_id,
                metadata_json, prev_hash, hash
         FROM audit_log ORDER BY seq ASC`,
      );
      const entries: AuditLogEntry[] = res.rows.map((r) => ({
        seq: Number(r.seq),
        id: r.id,
        tenant_id: r.tenant_id,
        ts: r.ts instanceof Date ? r.ts.toISOString() : new Date(r.ts).toISOString(),
        actor: r.actor,
        action: r.action,
        entity: r.entity,
        entity_id: r.entity_id,
        metadata_json: r.metadata_json,
        prev_hash: r.prev_hash,
        hash: r.hash,
      }));
      return verifyAuditChain(entries, {
        expectedTenantId: tenantId,
        expectedInitialPrevHash: GENESIS_PREV_HASH,
      });
    });
  }
}

/**
 * Helper to dynamically create a `pg.Pool` when `DATABASE_URL` is configured
 * (requires installing `pg` in deployment environments).
 */
export async function createPgPoolFromEnv(
  connectionString = process.env["DATABASE_URL"],
): Promise<PgPoolLike> {
  if (!connectionString || !connectionString.trim()) {
    throw new Error("DATABASE_URL is not configured.");
  }
  const pgModule = (await import("pg" as string)) as {
    Pool: new (config: { connectionString: string }) => PgPoolLike;
  };
  return new pgModule.Pool({ connectionString });
}
