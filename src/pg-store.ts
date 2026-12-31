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
  BreachCaseView,
  BreachSeverity,
  BreachStatus,
  ConsentChannel,
  ConsentCheckResponse,
  ConsentRecordView,
  ConsentSource,
  ConsentStatus,
  ErasureStatus,
  ErasureTaskView,
  IdempotencyRecord,
  NoticeOnlyItemView,
  NoticeView,
  NotificationDeliveryRecord,
  OtpChallengeRecord,
  PrincipalConsentHubView,
  ProcessorAck,
  RightsRequestStatus,
  RightsRequestType,
  RightsRequestView,
} from "./types.ts";
import type { SupportedLanguage } from "./validator.ts";

function toIsoString(v: string | Date): string {
  return v instanceof Date ? v.toISOString() : new Date(v).toISOString();
}

function toIsoOrNull(v: string | Date | null): string | null {
  return v === null ? null : toIsoString(v);
}

export interface PgCreateConsentParams {
  readonly id: string;
  readonly principal_id: string;
  readonly purpose_id: string;
  readonly purpose_code: string;
  readonly notice_id: string;
  readonly status: ConsentStatus;
  readonly channel: ConsentChannel;
  readonly source: ConsentSource;
  readonly cm_artefact_ref?: string | null;
  readonly supersedes_consent_id?: string | null;
  readonly granted_at?: string | null;
  readonly expires_at?: string | null;
  readonly notification_flagged?: boolean;
  readonly proof_ref?: string | null;
  readonly actor: string;
  readonly idempotency_key?: string | null;
  readonly audit_entry_id: string;
}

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

  async listAuditEntries(tenantId: string): Promise<AuditLogEntry[]> {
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
      return res.rows.map((r) => ({
        seq: Number(r.seq),
        id: r.id,
        tenant_id: r.tenant_id,
        ts: toIsoString(r.ts),
        actor: r.actor,
        action: r.action,
        entity: r.entity,
        entity_id: r.entity_id,
        metadata_json: r.metadata_json,
        prev_hash: r.prev_hash,
        hash: r.hash,
      }));
    });
  }

  async getPrincipalConsentHub(
    tenantId: string,
    idOrCbs: string,
  ): Promise<PrincipalConsentHubView> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const principalRes = await client.query<{
        id: string;
        cbs_customer_id: string;
        masked_mobile: string;
        language: SupportedLanguage;
        kyc_status: PrincipalConsentHubView["principal"]["kyc_status"];
        is_minor: boolean;
        cache_epoch: string | number;
      }>(
        `SELECT id, cbs_customer_id, masked_mobile, language, kyc_status, is_minor, cache_epoch
         FROM data_principal
         WHERE id = $1 OR cbs_customer_id = $1
         LIMIT 1`,
        [idOrCbs],
      );
      const p = principalRes.rows[0];
      if (!p) {
        throw new TrustGateError(
          404,
          "principal_not_found",
          `Principal "${idOrCbs}" not found in tenant.`,
        );
      }

      const consentsRes = await client.query<{
        id: string;
        purpose_code: string;
        purpose_title: string;
        status: ConsentStatus;
        channel: ConsentChannel;
        source: ConsentSource;
        cm_artefact_ref: string | null;
        supersedes_consent_id: string | null;
        notice_version: string;
        granted_at: string | Date | null;
        withdrawn_at: string | Date | null;
        expires_at: string | Date | null;
        notification_flagged: boolean;
      }>(
        `SELECT c.id, pur.code AS purpose_code, pur.title AS purpose_title,
                c.status, c.channel, c.source, c.cm_artefact_ref,
                c.supersedes_consent_id, n.version AS notice_version,
                c.granted_at, c.withdrawn_at, c.expires_at, c.notification_flagged
         FROM consent c
         JOIN purpose pur ON pur.tenant_id = c.tenant_id AND pur.id = c.purpose_id
         JOIN notice n ON n.tenant_id = c.tenant_id AND n.id = c.notice_id
         WHERE c.principal_id = $1
         ORDER BY c.created_at DESC`,
        [p.id],
      );

      const consents: ConsentRecordView[] = consentsRes.rows.map((r) => ({
        id: r.id,
        purpose_code: r.purpose_code,
        purpose_title: r.purpose_title,
        status: r.status,
        channel: r.channel,
        source: r.source,
        cm_artefact_ref: r.cm_artefact_ref,
        supersedes_consent_id: r.supersedes_consent_id,
        notice_version: r.notice_version,
        granted_at: toIsoOrNull(r.granted_at),
        withdrawn_at: toIsoOrNull(r.withdrawn_at),
        expires_at: toIsoOrNull(r.expires_at),
        notification_flagged: r.notification_flagged,
      }));

      const counts = { active: 0, pending: 0, expired: 0, withdrawn: 0 };
      for (const c of consents) {
        if (c.status === "active") counts.active += 1;
        else if (c.status === "pending") counts.pending += 1;
        else if (c.status === "expired") counts.expired += 1;
        else if (c.status === "withdrawn") counts.withdrawn += 1;
      }

      const noticeOnlyRes = await client.query<{
        purpose_code: string;
        title: string;
        law_ref: string | null;
        description: string;
      }>(
        `SELECT pur.code AS purpose_code, pur.title, lh.law_ref, pur.description
         FROM purpose pur
         LEFT JOIN legal_hold_rule lh
           ON lh.tenant_id = pur.tenant_id AND lh.id = pur.legal_hold_rule_id
         WHERE pur.legal_basis = 'legal_obligation' AND pur.active = true
         ORDER BY pur.code ASC`,
      );
      const notice_only_items: NoticeOnlyItemView[] = noticeOnlyRes.rows.map((r) => ({
        purpose_code: r.purpose_code,
        title: r.title,
        law_ref: r.law_ref ?? "Statutory Banking Mandate",
        description: r.description,
      }));

      return {
        principal: {
          id: p.id,
          cbs_customer_id: p.cbs_customer_id,
          masked_mobile: p.masked_mobile,
          language: p.language,
          kyc_status: p.kyc_status,
          is_minor: p.is_minor,
          cache_epoch: Number(p.cache_epoch),
          counts,
        },
        consents,
        notice_only_items,
      };
    });
  }

  async createConsent(
    tenantId: string,
    params: PgCreateConsentParams,
  ): Promise<{ readonly consent: ConsentRecordView; readonly newEpoch: number | null }> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const nowIso = this.now().toISOString();
      const inserted = await client.query<{
        id: string;
        purpose_code: string;
        purpose_title: string;
        status: ConsentStatus;
        channel: ConsentChannel;
        source: ConsentSource;
        cm_artefact_ref: string | null;
        supersedes_consent_id: string | null;
        notice_version: string;
        granted_at: string | Date | null;
        withdrawn_at: string | Date | null;
        expires_at: string | Date | null;
        notification_flagged: boolean;
      }>(
        `INSERT INTO consent (
           id, tenant_id, principal_id, purpose_id, notice_id, status, channel, source,
           cm_artefact_ref, supersedes_consent_id, granted_at, expires_at,
           notification_flagged, proof_ref
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         RETURNING id,
                   (SELECT code FROM purpose WHERE id = $4) AS purpose_code,
                   (SELECT title FROM purpose WHERE id = $4) AS purpose_title,
                   status, channel, source, cm_artefact_ref, supersedes_consent_id,
                   (SELECT version FROM notice WHERE id = $5) AS notice_version,
                   granted_at, withdrawn_at, expires_at, notification_flagged`,
        [
          params.id,
          tenantId,
          params.principal_id,
          params.purpose_id,
          params.notice_id,
          params.status,
          params.channel,
          params.source,
          params.cm_artefact_ref ?? null,
          params.supersedes_consent_id ?? null,
          params.granted_at ?? (params.status === "active" ? nowIso : null),
          params.expires_at ?? null,
          params.notification_flagged ?? false,
          params.proof_ref ?? null,
        ],
      );
      const row = inserted.rows[0];
      if (!row) {
        throw new TrustGateError(500, "consent_insert_failed", "Consent insert failed.");
      }

      const eventType = params.status === "active" ? "consent.granted" : `consent.${params.status}`;
      await client.query(
        `INSERT INTO consent_event (tenant_id, consent_id, event_type, actor, payload_json, idempotency_key)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
        [
          tenantId,
          row.id,
          eventType,
          params.actor,
          JSON.stringify({ channel: params.channel, supersedes_consent_id: params.supersedes_consent_id ?? null }),
          params.idempotency_key ?? null,
        ],
      );

      let newEpoch: number | null = null;
      if (params.status === "active") {
        const epochRes = await client.query<{ cache_epoch: string | number }>(
          `UPDATE data_principal SET cache_epoch = cache_epoch + 1 WHERE id = $1 RETURNING cache_epoch`,
          [params.principal_id],
        );
        newEpoch = Number(epochRes.rows[0]?.cache_epoch ?? 0);
        await client.query(
          `INSERT INTO outbox_event (tenant_id, topic, aggregate_type, aggregate_id, payload_json)
           VALUES ($1, 'consent.granted', 'consent', $2, $3::jsonb)`,
          [tenantId, row.id, JSON.stringify({ consent_id: row.id, purpose_code: params.purpose_code })],
        );
      }

      await this.appendAuditInTx(client, tenantId, {
        id: params.audit_entry_id,
        actor: params.actor,
        action: eventType,
        entity: "consent",
        entity_id: row.id,
        metadata_json: { purpose_code: params.purpose_code, channel: params.channel },
        ts: nowIso,
      });

      return {
        newEpoch,
        consent: {
          id: row.id,
          purpose_code: row.purpose_code,
          purpose_title: row.purpose_title,
          status: row.status,
          channel: row.channel,
          source: row.source,
          cm_artefact_ref: row.cm_artefact_ref,
          supersedes_consent_id: row.supersedes_consent_id,
          notice_version: row.notice_version,
          granted_at: toIsoOrNull(row.granted_at),
          withdrawn_at: toIsoOrNull(row.withdrawn_at),
          expires_at: toIsoOrNull(row.expires_at),
          notification_flagged: row.notification_flagged,
        },
      };
    });
  }

  async approveConsentAtomic(
    tenantId: string,
    consentId: string,
    checkerId: string,
    expiresAtIso: string,
    auditEntryId: string,
    idempotencyKey?: string | null,
  ): Promise<{ readonly consent: ConsentRecordView; readonly newEpoch: number }> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const nowIso = this.now().toISOString();
      const updatedRes = await client.query<{
        id: string;
        principal_id: string;
        purpose_code: string;
        purpose_title: string;
        channel: ConsentChannel;
        source: ConsentSource;
        cm_artefact_ref: string | null;
        supersedes_consent_id: string | null;
        notice_version: string;
        granted_at: string | Date | null;
        withdrawn_at: string | Date | null;
        expires_at: string | Date | null;
        notification_flagged: boolean;
      }>(
        `UPDATE consent c
         SET status = 'active', granted_at = $2, expires_at = $3,
             approved_by = $4, approved_at = $2
         FROM purpose pur, notice n
         WHERE c.id = $1 AND c.status = 'pending'
           AND pur.tenant_id = c.tenant_id AND pur.id = c.purpose_id
           AND n.tenant_id = c.tenant_id AND n.id = c.notice_id
         RETURNING c.id, c.principal_id, pur.code AS purpose_code, pur.title AS purpose_title,
                   c.channel, c.source, c.cm_artefact_ref, c.supersedes_consent_id,
                   n.version AS notice_version, c.granted_at, c.withdrawn_at,
                   c.expires_at, c.notification_flagged`,
        [consentId, nowIso, expiresAtIso, checkerId],
      );
      const row = updatedRes.rows[0];
      if (!row) {
        throw new TrustGateError(
          409,
          "consent_not_pending",
          `Pending consent "${consentId}" not found for approval.`,
        );
      }

      const epochRes = await client.query<{ cache_epoch: string | number }>(
        `UPDATE data_principal SET cache_epoch = cache_epoch + 1 WHERE id = $1 RETURNING cache_epoch`,
        [row.principal_id],
      );
      const newEpoch = Number(epochRes.rows[0]?.cache_epoch ?? 0);

      await client.query(
        `INSERT INTO consent_event (tenant_id, consent_id, event_type, actor, payload_json, idempotency_key)
         VALUES ($1, $2, 'consent.approved', $3, $4::jsonb, $5)`,
        [tenantId, row.id, checkerId, JSON.stringify({ new_cache_epoch: newEpoch }), idempotencyKey ?? null],
      );
      await client.query(
        `INSERT INTO outbox_event (tenant_id, topic, aggregate_type, aggregate_id, payload_json)
         VALUES ($1, 'consent.granted', 'consent', $2, $3::jsonb)`,
        [tenantId, row.id, JSON.stringify({ consent_id: row.id, purpose_code: row.purpose_code })],
      );
      await this.appendAuditInTx(client, tenantId, {
        id: auditEntryId,
        actor: checkerId,
        action: "consent.approved",
        entity: "consent",
        entity_id: row.id,
        metadata_json: { new_cache_epoch: newEpoch, purpose_code: row.purpose_code },
        ts: nowIso,
      });

      return {
        newEpoch,
        consent: {
          id: row.id,
          purpose_code: row.purpose_code,
          purpose_title: row.purpose_title,
          status: "active",
          channel: row.channel,
          source: row.source,
          cm_artefact_ref: row.cm_artefact_ref,
          supersedes_consent_id: row.supersedes_consent_id,
          notice_version: row.notice_version,
          granted_at: toIsoOrNull(row.granted_at),
          withdrawn_at: toIsoOrNull(row.withdrawn_at),
          expires_at: toIsoOrNull(row.expires_at),
          notification_flagged: row.notification_flagged,
        },
      };
    });
  }

  async listErasureTasks(
    tenantId: string,
    status?: ErasureStatus,
  ): Promise<ErasureTaskView[]> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = status
        ? await client.query<{
            id: string;
            principal_id: string;
            consent_id: string;
            status: ErasureStatus;
            held_by_rule_id: string | null;
            hold_reason: string | null;
            processor_acks_json: ProcessorAck[];
            created_at: string | Date;
            completed_at: string | Date | null;
          }>(
            `SELECT id, principal_id, consent_id, status, held_by_rule_id, hold_reason,
                    processor_acks_json, created_at, completed_at
             FROM erasure_task WHERE status = $1 ORDER BY created_at ASC`,
            [status],
          )
        : await client.query<{
            id: string;
            principal_id: string;
            consent_id: string;
            status: ErasureStatus;
            held_by_rule_id: string | null;
            hold_reason: string | null;
            processor_acks_json: ProcessorAck[];
            created_at: string | Date;
            completed_at: string | Date | null;
          }>(
            `SELECT id, principal_id, consent_id, status, held_by_rule_id, hold_reason,
                    processor_acks_json, created_at, completed_at
             FROM erasure_task ORDER BY created_at ASC`,
          );
      return res.rows.map((r) => ({
        id: r.id,
        principal_id: r.principal_id,
        consent_id: r.consent_id,
        status: r.status,
        held_by_rule_id: r.held_by_rule_id,
        hold_reason: r.hold_reason,
        processor_acks: r.processor_acks_json ?? [],
        created_at: toIsoString(r.created_at),
        completed_at: toIsoOrNull(r.completed_at),
      }));
    });
  }

  async updateErasureTask(
    tenantId: string,
    taskId: string,
    update: {
      readonly status: "done" | "held";
      readonly held_by_rule_id?: string | null;
      readonly hold_reason?: string | null;
      readonly processor_acks?: readonly ProcessorAck[];
    },
    actor: string,
    auditEntryId: string,
  ): Promise<ErasureTaskView> {
    if (update.status === "held" && (!update.held_by_rule_id || !update.hold_reason?.trim())) {
      throw new TrustGateError(
        400,
        "legal_hold_reason_required",
        "held status requires both held_by_rule_id and non-empty hold_reason.",
      );
    }
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const nowIso = this.now().toISOString();
      const res = await client.query<{
        id: string;
        principal_id: string;
        consent_id: string;
        status: ErasureStatus;
        held_by_rule_id: string | null;
        hold_reason: string | null;
        processor_acks_json: ProcessorAck[];
        created_at: string | Date;
        completed_at: string | Date | null;
      }>(
        `UPDATE erasure_task
         SET status = $2,
             held_by_rule_id = CASE WHEN $2 = 'held' THEN $3 ELSE held_by_rule_id END,
             hold_reason = CASE WHEN $2 = 'held' THEN $4 ELSE hold_reason END,
             completed_at = CASE WHEN $2 = 'done' THEN $5::timestamptz ELSE NULL END,
             processor_acks_json = COALESCE($6::jsonb, processor_acks_json)
         WHERE id = $1
         RETURNING id, principal_id, consent_id, status, held_by_rule_id, hold_reason,
                   processor_acks_json, created_at, completed_at`,
        [
          taskId,
          update.status,
          update.held_by_rule_id ?? null,
          update.hold_reason?.trim() ?? null,
          nowIso,
          update.processor_acks ? JSON.stringify(update.processor_acks) : null,
        ],
      );
      const r = res.rows[0];
      if (!r) {
        throw new TrustGateError(404, "erasure_task_not_found", "Erasure task not found.");
      }
      await this.appendAuditInTx(client, tenantId, {
        id: auditEntryId,
        actor,
        action: `erasure.${update.status}`,
        entity: "erasure_task",
        entity_id: r.id,
        metadata_json: { held_by_rule_id: r.held_by_rule_id },
        ts: nowIso,
      });
      return {
        id: r.id,
        principal_id: r.principal_id,
        consent_id: r.consent_id,
        status: r.status,
        held_by_rule_id: r.held_by_rule_id,
        hold_reason: r.hold_reason,
        processor_acks: r.processor_acks_json ?? [],
        created_at: toIsoString(r.created_at),
        completed_at: toIsoOrNull(r.completed_at),
      };
    });
  }

  async listRightsRequests(tenantId: string): Promise<RightsRequestView[]> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<{
        id: string;
        principal_id: string;
        type: RightsRequestType;
        status: RightsRequestStatus;
        summary: string;
        received_at: string | Date;
        due_at: string | Date;
        closed_at: string | Date | null;
        resolution_note: string | null;
      }>(
        `SELECT id, principal_id, type, status, summary, received_at, due_at, closed_at, resolution_note
         FROM rights_request ORDER BY received_at DESC`,
      );
      return res.rows.map((r) => ({
        id: r.id,
        principal_id: r.principal_id,
        type: r.type,
        status: r.status,
        summary: r.summary,
        received_at: toIsoString(r.received_at),
        due_at: toIsoString(r.due_at),
        closed_at: toIsoOrNull(r.closed_at),
        resolution_note: r.resolution_note,
      }));
    });
  }

  async createRightsRequest(
    tenantId: string,
    params: {
      readonly id: string;
      readonly principal_id: string;
      readonly type: RightsRequestType;
      readonly summary: string;
      readonly actor: string;
      readonly audit_entry_id: string;
    },
  ): Promise<RightsRequestView> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const nowIso = this.now().toISOString();
      const dueIso = new Date(this.now().getTime() + 90 * 24 * 60 * 60 * 1000).toISOString();
      const res = await client.query<{
        id: string;
        principal_id: string;
        type: RightsRequestType;
        status: RightsRequestStatus;
        summary: string;
        received_at: string | Date;
        due_at: string | Date;
        closed_at: string | Date | null;
        resolution_note: string | null;
      }>(
        `INSERT INTO rights_request (id, tenant_id, principal_id, type, status, summary, received_at, due_at)
         VALUES ($1, $2, $3, $4, 'open', $5, $6, $7)
         RETURNING id, principal_id, type, status, summary, received_at, due_at, closed_at, resolution_note`,
        [params.id, tenantId, params.principal_id, params.type, params.summary, nowIso, dueIso],
      );
      const r = res.rows[0]!;
      await this.appendAuditInTx(client, tenantId, {
        id: params.audit_entry_id,
        actor: params.actor,
        action: "rights_request.created",
        entity: "rights_request",
        entity_id: r.id,
        metadata_json: { type: r.type, due_at: dueIso },
        ts: nowIso,
      });
      return {
        id: r.id,
        principal_id: r.principal_id,
        type: r.type,
        status: r.status,
        summary: r.summary,
        received_at: toIsoString(r.received_at),
        due_at: toIsoString(r.due_at),
        closed_at: toIsoOrNull(r.closed_at),
        resolution_note: r.resolution_note,
      };
    });
  }

  async updateRightsRequest(
    tenantId: string,
    id: string,
    status: RightsRequestStatus,
    resolutionNote: string | null,
    actor: string,
    auditEntryId: string,
  ): Promise<RightsRequestView> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const nowIso = this.now().toISOString();
      const closedAt = status === "resolved" || status === "rejected" ? nowIso : null;
      const res = await client.query<{
        id: string;
        principal_id: string;
        type: RightsRequestType;
        status: RightsRequestStatus;
        summary: string;
        received_at: string | Date;
        due_at: string | Date;
        closed_at: string | Date | null;
        resolution_note: string | null;
      }>(
        `UPDATE rights_request
         SET status = $2, closed_at = $3, resolution_note = COALESCE($4, resolution_note)
         WHERE id = $1
         RETURNING id, principal_id, type, status, summary, received_at, due_at, closed_at, resolution_note`,
        [id, status, closedAt, resolutionNote],
      );
      const r = res.rows[0];
      if (!r) {
        throw new TrustGateError(404, "rights_request_not_found", "Rights request not found.");
      }
      await this.appendAuditInTx(client, tenantId, {
        id: auditEntryId,
        actor,
        action: `rights_request.${status}`,
        entity: "rights_request",
        entity_id: r.id,
        metadata_json: { status },
        ts: nowIso,
      });
      return {
        id: r.id,
        principal_id: r.principal_id,
        type: r.type,
        status: r.status,
        summary: r.summary,
        received_at: toIsoString(r.received_at),
        due_at: toIsoString(r.due_at),
        closed_at: toIsoOrNull(r.closed_at),
        resolution_note: r.resolution_note,
      };
    });
  }

  async listBreaches(tenantId: string): Promise<BreachCaseView[]> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<{
        id: string;
        title: string;
        severity: BreachSeverity;
        aware_at: string | Date;
        affected_count: number;
        board_initial_sent_at: string | Date | null;
        individuals_intimated_at: string | Date | null;
        board_report_due_at: string | Date;
        board_report_sent_at: string | Date | null;
        extension_until: string | Date | null;
        status: BreachStatus;
      }>(
        `SELECT id, title, severity, aware_at, affected_count, board_initial_sent_at,
                individuals_intimated_at, board_report_due_at, board_report_sent_at,
                extension_until, status
         FROM breach_case ORDER BY aware_at DESC`,
      );
      return res.rows.map((b) => this.mapBreachRow(b));
    });
  }

  async createBreachCase(
    tenantId: string,
    params: {
      readonly id: string;
      readonly title: string;
      readonly severity: BreachSeverity;
      readonly aware_at: string;
      readonly affected_count: number;
      readonly summary?: string;
      readonly actor: string;
      readonly audit_entry_id: string;
    },
  ): Promise<BreachCaseView> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const awareIso = new Date(params.aware_at).toISOString();
      const dueIso = new Date(new Date(awareIso).getTime() + 72 * 60 * 60 * 1000).toISOString();
      const res = await client.query<{
        id: string;
        title: string;
        severity: BreachSeverity;
        aware_at: string | Date;
        affected_count: number;
        board_initial_sent_at: string | Date | null;
        individuals_intimated_at: string | Date | null;
        board_report_due_at: string | Date;
        board_report_sent_at: string | Date | null;
        extension_until: string | Date | null;
        status: BreachStatus;
      }>(
        `INSERT INTO breach_case (id, tenant_id, title, severity, aware_at, affected_count, board_report_due_at, status, summary)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'open', $8)
         RETURNING id, title, severity, aware_at, affected_count, board_initial_sent_at,
                   individuals_intimated_at, board_report_due_at, board_report_sent_at,
                   extension_until, status`,
        [
          params.id,
          tenantId,
          params.title,
          params.severity,
          awareIso,
          params.affected_count,
          dueIso,
          params.summary ?? "",
        ],
      );
      const b = res.rows[0]!;
      await client.query(
        `INSERT INTO outbox_event (tenant_id, topic, aggregate_type, aggregate_id, payload_json)
         VALUES ($1, 'breach.open', 'breach_case', $2, $3::jsonb)`,
        [tenantId, b.id, JSON.stringify({ breach_id: b.id, severity: b.severity, board_report_due_at: dueIso })],
      );
      await this.appendAuditInTx(client, tenantId, {
        id: params.audit_entry_id,
        actor: params.actor,
        action: "breach.opened",
        entity: "breach_case",
        entity_id: b.id,
        metadata_json: { severity: b.severity, affected_count: b.affected_count },
        ts: this.now().toISOString(),
      });
      return this.mapBreachRow(b);
    });
  }

  private mapBreachRow(b: {
    id: string;
    title: string;
    severity: BreachSeverity;
    aware_at: string | Date;
    affected_count: number;
    board_initial_sent_at: string | Date | null;
    individuals_intimated_at: string | Date | null;
    board_report_due_at: string | Date;
    board_report_sent_at: string | Date | null;
    extension_until: string | Date | null;
    status: BreachStatus;
  }): BreachCaseView {
    const awareIso = toIsoString(b.aware_at);
    const dueIso = toIsoString(b.board_report_due_at);
    const extIso = toIsoOrNull(b.extension_until);
    const sentIso = toIsoOrNull(b.board_report_sent_at);
    const nowMs = this.now().getTime();
    const elapsedHours = (nowMs - new Date(awareIso).getTime()) / (60 * 60 * 1000);
    const effectiveDueMs = new Date(extIso ?? dueIso).getTime();
    const alerts: ("24h" | "48h" | "60h" | "overdue")[] = [];
    if (!sentIso) {
      if (elapsedHours >= 24) alerts.push("24h");
      if (elapsedHours >= 48) alerts.push("48h");
      if (elapsedHours >= 60) alerts.push("60h");
      if (nowMs > effectiveDueMs) alerts.push("overdue");
    }
    return {
      id: b.id,
      title: b.title,
      severity: b.severity,
      aware_at: awareIso,
      affected_count: b.affected_count,
      board_initial_sent_at: toIsoOrNull(b.board_initial_sent_at),
      individuals_intimated_at: toIsoOrNull(b.individuals_intimated_at),
      board_report_due_at: dueIso,
      board_report_sent_at: sentIso,
      extension_until: extIso,
      status: b.status,
      alerts,
    };
  }

  async listNotifications(
    tenantId: string,
    consentId?: string,
  ): Promise<NotificationDeliveryRecord[]> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = consentId
        ? await client.query<{
            id: string;
            tenant_id: string;
            consent_id: string;
            channel: NotificationDeliveryRecord["channel"];
            status: NotificationDeliveryRecord["status"];
            attempts: number;
            last_error: string | null;
            receipt_text: string;
            created_at: string | Date;
            updated_at: string | Date;
          }>(
            `SELECT id, tenant_id, consent_id, channel, status, attempts, last_error,
                    receipt_text, created_at, updated_at
             FROM notification_delivery WHERE consent_id = $1 ORDER BY created_at DESC`,
            [consentId],
          )
        : await client.query<{
            id: string;
            tenant_id: string;
            consent_id: string;
            channel: NotificationDeliveryRecord["channel"];
            status: NotificationDeliveryRecord["status"];
            attempts: number;
            last_error: string | null;
            receipt_text: string;
            created_at: string | Date;
            updated_at: string | Date;
          }>(
            `SELECT id, tenant_id, consent_id, channel, status, attempts, last_error,
                    receipt_text, created_at, updated_at
             FROM notification_delivery ORDER BY created_at DESC`,
          );
      return res.rows.map((n) => ({
        id: n.id,
        tenant_id: n.tenant_id,
        consent_id: n.consent_id,
        channel: n.channel,
        status: n.status,
        attempts: n.attempts,
        last_error: n.last_error,
        receipt_text: n.receipt_text,
        created_at: toIsoString(n.created_at),
        updated_at: toIsoString(n.updated_at),
      }));
    });
  }

  async getIdempotency(
    tenantId: string,
    key: string,
  ): Promise<IdempotencyRecord | null> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<{
        tenant_id: string;
        key: string;
        method: string;
        path: string;
        request_hash: string;
        status_code: number;
        response_json: unknown;
        created_at: string | Date;
      }>(
        `SELECT tenant_id, key, method, path, request_hash, status_code, response_json, created_at
         FROM idempotency_key WHERE key = $1 LIMIT 1`,
        [key],
      );
      const r = res.rows[0];
      if (!r) return null;
      return {
        tenant_id: r.tenant_id,
        key: r.key,
        method: r.method,
        path: r.path,
        request_hash: r.request_hash,
        status_code: r.status_code,
        response_json: r.response_json,
        created_at: toIsoString(r.created_at),
      };
    });
  }

  async setIdempotency(record: IdempotencyRecord): Promise<void> {
    await withTenantTransaction(this.pool, record.tenant_id, async (client) => {
      await client.query(
        `INSERT INTO idempotency_key (tenant_id, key, method, path, request_hash, status_code, response_json)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
         ON CONFLICT (tenant_id, key) DO NOTHING`,
        [
          record.tenant_id,
          record.key,
          record.method,
          record.path,
          record.request_hash,
          record.status_code,
          JSON.stringify(record.response_json),
        ],
      );
    });
  }

  async hasCmReplay(tenantId: string, nonceOrArtefactId: string): Promise<boolean> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query(
        `SELECT 1 FROM cm_replay_guard WHERE nonce_or_artefact_id = $1 LIMIT 1`,
        [nonceOrArtefactId],
      );
      return res.rows.length > 0;
    });
  }

  async recordCmReplay(tenantId: string, nonceOrArtefactId: string): Promise<void> {
    await withTenantTransaction(this.pool, tenantId, async (client) => {
      await client.query(
        `INSERT INTO cm_replay_guard (tenant_id, nonce_or_artefact_id)
         VALUES ($1, $2) ON CONFLICT (tenant_id, nonce_or_artefact_id) DO NOTHING`,
        [tenantId, nonceOrArtefactId],
      );
    });
  }

  async saveOtpChallenge(challenge: OtpChallengeRecord): Promise<void> {
    await withTenantTransaction(this.pool, challenge.tenant_id, async (client) => {
      await client.query(
        `INSERT INTO otp_challenge
           (id, tenant_id, principal_id, purpose_id, notice_id, channel, code_hash, attempts, max_attempts, expires_at, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
        [
          challenge.id,
          challenge.tenant_id,
          challenge.principal_id,
          challenge.purpose_id,
          challenge.notice_id,
          challenge.channel,
          challenge.code_hash,
          challenge.attempts,
          challenge.max_attempts,
          challenge.expires_at,
          challenge.status,
        ],
      );
    });
  }

  async getTenant(tenantId: string): Promise<{
    readonly id: string;
    readonly vendor_id: string;
    readonly bank_name: string;
    readonly dpo_contact: string;
    readonly grievance_contact: string;
  }> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<{
        id: string;
        vendor_id: string;
        bank_name: string;
        dpo_contact: string;
        grievance_contact: string;
      }>(
        `SELECT id, vendor_id, bank_name, dpo_contact, grievance_contact
         FROM tenant WHERE id = $1 LIMIT 1`,
        [tenantId],
      );
      const row = res.rows[0];
      if (!row) {
        throw new TrustGateError(403, "unknown_tenant", "Tenant not authorized.");
      }
      return row;
    });
  }

  async updateBreachCase(
    tenantId: string,
    id: string,
    patch: {
      readonly board_initial_sent_at?: string;
      readonly individuals_intimated_at?: string;
      readonly board_report_sent_at?: string;
      readonly extension_until?: string;
      readonly status?: BreachStatus;
    },
    actor: string,
    auditEntryId: string,
  ): Promise<BreachCaseView> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<{
        id: string;
        title: string;
        severity: BreachSeverity;
        aware_at: string | Date;
        affected_count: number;
        board_initial_sent_at: string | Date | null;
        individuals_intimated_at: string | Date | null;
        board_report_due_at: string | Date;
        board_report_sent_at: string | Date | null;
        extension_until: string | Date | null;
        status: BreachStatus;
      }>(
        `UPDATE breach_case
         SET board_initial_sent_at = COALESCE($2::timestamptz, board_initial_sent_at),
             individuals_intimated_at = COALESCE($3::timestamptz, individuals_intimated_at),
             board_report_sent_at = COALESCE($4::timestamptz, board_report_sent_at),
             extension_until = COALESCE($5::timestamptz, extension_until),
             status = COALESCE($6, status)
         WHERE id = $1
         RETURNING id, title, severity, aware_at, affected_count, board_initial_sent_at,
                   individuals_intimated_at, board_report_due_at, board_report_sent_at,
                   extension_until, status`,
        [
          id,
          patch.board_initial_sent_at ?? null,
          patch.individuals_intimated_at ?? null,
          patch.board_report_sent_at ?? null,
          patch.extension_until ?? null,
          patch.status ?? null,
        ],
      );
      const row = res.rows[0];
      if (!row) {
        throw new TrustGateError(404, "breach_not_found", "Breach case not found.");
      }
      await this.appendAuditInTx(client, tenantId, {
        id: auditEntryId,
        actor,
        action: "breach.updated",
        entity: "breach_case",
        entity_id: row.id,
        metadata_json: { status: row.status, extension_until: toIsoOrNull(row.extension_until) },
        ts: this.now().toISOString(),
      });
      return this.mapBreachRow(row);
    });
  }

  async findPurposeByCode(
    tenantId: string,
    purposeCode: string,
  ): Promise<{
    readonly id: string;
    readonly code: string;
    readonly title: string;
    readonly legal_basis: "consent" | "legal_obligation";
    readonly retention_days: number;
  } | null> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<{
        id: string;
        code: string;
        title: string;
        legal_basis: "consent" | "legal_obligation";
        retention_days: number;
      }>(
        `SELECT id, code, title, legal_basis, retention_days
         FROM purpose WHERE code = $1 LIMIT 1`,
        [purposeCode.trim().toUpperCase()],
      );
      return res.rows[0] ?? null;
    });
  }

  async findPrincipalAndActiveConsent(
    tenantId: string,
    principalIdOrCbs: string,
    purposeId: string,
  ): Promise<{
    readonly principal_id: string;
    readonly language: SupportedLanguage;
    readonly active_consent_id: string | null;
  }> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const pRes = await client.query<{ id: string; language: SupportedLanguage }>(
        `SELECT id, language FROM data_principal
         WHERE id = $1 OR cbs_customer_id = $1 LIMIT 1`,
        [principalIdOrCbs],
      );
      const p = pRes.rows[0];
      if (!p) {
        throw new TrustGateError(
          404,
          "principal_not_found",
          `Principal "${principalIdOrCbs}" not found in tenant.`,
        );
      }
      const cRes = await client.query<{ id: string }>(
        `SELECT id FROM consent
         WHERE principal_id = $1 AND purpose_id = $2 AND status = 'active'
         LIMIT 1`,
        [p.id, purposeId],
      );
      return {
        principal_id: p.id,
        language: p.language,
        active_consent_id: cRes.rows[0]?.id ?? null,
      };
    });
  }

  /**
   * Checks and records BOTH `nonce` and `artefactId` in `cm_replay_guard`
   * inside one RLS-scoped PostgreSQL transaction. Throws `409 cm_replay_detected`
   * if either identifier was already seen.
   */
  async checkAndRecordCmReplay(
    tenantId: string,
    nonce: string,
    artefactId: string,
  ): Promise<void> {
    const cleanNonce = nonce.trim();
    const cleanArtefact = artefactId.trim();
    if (!cleanNonce || !cleanArtefact) {
      throw new TrustGateError(
        409,
        "cm_replay_detected",
        "Consent Manager webhook replay guard requires non-empty nonce and artefact_id.",
      );
    }
    await withTenantTransaction(this.pool, tenantId, async (client) => {
      const existing = await client.query<{ nonce_or_artefact_id: string }>(
        `SELECT nonce_or_artefact_id FROM cm_replay_guard
         WHERE nonce_or_artefact_id = $1 OR nonce_or_artefact_id = $2
         LIMIT 1`,
        [cleanNonce, cleanArtefact],
      );
      if (existing.rows.length > 0) {
        throw new TrustGateError(
          409,
          "cm_replay_detected",
          "Consent Manager webhook replay detected for nonce or artefact_id.",
        );
      }
      await client.query(
        `INSERT INTO cm_replay_guard (tenant_id, nonce_or_artefact_id)
         VALUES ($1, $2), ($1, $3)`,
        [tenantId, cleanNonce, cleanArtefact],
      );
    });
  }

  /**
   * Retention-expiry lifecycle job against PostgreSQL under RLS:
   * flips active consents with `expires_at <= now()` to `expired`, bumps
   * `data_principal.cache_epoch`, creates `erasure_task` + `outbox_event`,
   * and appends hash-linked `audit_log` rows atomically.
   */
  async runRetentionExpiryJob(
    tenantId: string,
    actor = "system:retention-job",
    idPrefix = `job-${Date.now()}`,
  ): Promise<{
    readonly expired_consent_ids: readonly string[];
    readonly erasure_task_ids: readonly string[];
  }> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const nowIso = this.now().toISOString();
      const dueRes = await client.query<{
        id: string;
        principal_id: string;
        purpose_code: string;
      }>(
        `SELECT c.id, c.principal_id, p.code AS purpose_code
         FROM consent c
         JOIN purpose p ON p.tenant_id = c.tenant_id AND p.id = c.purpose_id
         WHERE c.status = 'active' AND c.expires_at IS NOT NULL AND c.expires_at <= $1::timestamptz
         ORDER BY c.expires_at ASC`,
        [nowIso],
      );

      const expiredConsentIds: string[] = [];
      const erasureTaskIds: string[] = [];

      for (let i = 0; i < dueRes.rows.length; i++) {
        const row = dueRes.rows[i]!;
        const taskId = `er-${idPrefix}-${i + 1}`;
        const auditId = `aud-${idPrefix}-${i + 1}`;

        await client.query(
          `UPDATE consent SET status = 'expired' WHERE id = $1 AND status = 'active'`,
          [row.id],
        );
        const epochRes = await client.query<{ cache_epoch: string | number }>(
          `UPDATE data_principal SET cache_epoch = cache_epoch + 1 WHERE id = $1 RETURNING cache_epoch`,
          [row.principal_id],
        );
        const newEpoch = Number(epochRes.rows[0]?.cache_epoch ?? 0);

        await client.query(
          `INSERT INTO erasure_task (id, tenant_id, principal_id, consent_id, status)
           VALUES ($1, $2, $3, $4, 'pending')`,
          [taskId, tenantId, row.principal_id, row.id],
        );
        await client.query(
          `INSERT INTO outbox_event (tenant_id, topic, aggregate_type, aggregate_id, payload_json)
           VALUES ($1, 'erasure.requested', 'erasure_task', $2, $3::jsonb)`,
          [
            tenantId,
            taskId,
            JSON.stringify({ consent_id: row.id, principal_id: row.principal_id, reason: "retention_period_elapsed" }),
          ],
        );
        await this.appendAuditInTx(client, tenantId, {
          id: auditId,
          actor,
          action: "consent.expired",
          entity: "consent",
          entity_id: row.id,
          metadata_json: {
            purpose_code: row.purpose_code,
            new_cache_epoch: newEpoch,
            erasure_task_id: taskId,
          },
          ts: nowIso,
        });

        expiredConsentIds.push(row.id);
        erasureTaskIds.push(taskId);
      }

      return {
        expired_consent_ids: expiredConsentIds,
        erasure_task_ids: erasureTaskIds,
      };
    });
  }

  /**
   * Reads minors (`is_minor = true`) whose DOB is present for minor-to-adult
   * transition checks under RLS.
   */
  async listMinorPrincipals(tenantId: string): Promise<
    Array<{
      readonly id: string;
      readonly cbs_customer_id: string;
      readonly dob: string | null;
      readonly is_minor: boolean;
    }>
  > {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<{
        id: string;
        cbs_customer_id: string;
        dob: string | Date | null;
        is_minor: boolean;
      }>(
        `SELECT id, cbs_customer_id, dob, is_minor
         FROM data_principal
         WHERE is_minor = true`,
      );
      return res.rows.map((r) => ({
        id: r.id,
        cbs_customer_id: r.cbs_customer_id,
        dob:
          r.dob === null
            ? null
            : r.dob instanceof Date
              ? r.dob.toISOString().slice(0, 10)
              : String(r.dob).slice(0, 10),
        is_minor: r.is_minor,
      }));
    });
  }
}

export class PostgresRuntimeConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PostgresRuntimeConfigError";
  }
}

export interface ValidateDbUrlOptions {
  readonly env: "uat" | "production";
  readonly allowInsecureDb?: boolean;
}

const VALID_SSL_MODES = new Set(["require", "verify-ca", "verify-full"]);

/**
 * Fail-fast validation of DATABASE_URL before server boot.
 * In production, DATABASE_URL is mandatory (no silent fallback to in-memory)
 * and TLS (`sslmode=require|verify-ca|verify-full`) is enforced unless
 * `allowInsecureDb` is explicitly true.
 */
export function validateDatabaseUrl(
  connectionString: string | undefined,
  options: ValidateDbUrlOptions,
): string | null {
  const trimmed = connectionString?.trim() ?? "";
  if (!trimmed) {
    if (options.env === "production") {
      throw new PostgresRuntimeConfigError(
        "DATABASE_URL is required when TRUSTGATE_ENV=production; refusing to fall back to InMemoryTrustGateStore.",
      );
    }
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new PostgresRuntimeConfigError("DATABASE_URL is not a valid URL.");
  }

  if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
    throw new PostgresRuntimeConfigError(
      `DATABASE_URL must use postgres:// or postgresql:// scheme (got ${parsed.protocol}).`,
    );
  }

  if (options.env === "production" && !options.allowInsecureDb) {
    const sslMode = parsed.searchParams.get("sslmode")?.toLowerCase() ?? "";
    if (!VALID_SSL_MODES.has(sslMode)) {
      throw new PostgresRuntimeConfigError(
        "DATABASE_URL must enforce TLS in production (sslmode=require, verify-ca, or verify-full).",
      );
    }
  }

  return trimmed;
}

/**
 * Startup guard ensuring PostgreSQL connects as a non-superuser role without
 * BYPASSRLS (otherwise PostgreSQL silently bypasses FORCE ROW LEVEL SECURITY).
 */
export async function validatePostgresRuntimeRole(
  pool: PgPoolLike,
): Promise<{ readonly role_name: string }> {
  const res = await pool.query<{
    role_name: string;
    rolsuper: boolean;
    rolbypassrls: boolean;
  }>(
    `SELECT current_user AS role_name, rolsuper, rolbypassrls
     FROM pg_roles WHERE rolname = current_user`,
  );
  const row = res.rows[0];
  if (!row) {
    throw new PostgresRuntimeConfigError(
      "Could not inspect current PostgreSQL role from pg_roles.",
    );
  }
  if (row.rolsuper || row.rolbypassrls) {
    throw new PostgresRuntimeConfigError(
      `PostgreSQL role "${row.role_name}" has ${row.rolsuper ? "SUPERUSER" : "BYPASSRLS"} privilege; use least-privilege role trustgate_app to enforce FORCE ROW LEVEL SECURITY.`,
    );
  }
  return { role_name: row.role_name };
}

/**
 * Helper to dynamically create a `pg.Pool` when `DATABASE_URL` is configured
 * (requires installing `pg` in deployment environments).
 */
export async function createPgPoolFromEnv(
  connectionString = process.env["DATABASE_URL"],
): Promise<PgPoolLike> {
  if (!connectionString || !connectionString.trim()) {
    throw new PostgresRuntimeConfigError("DATABASE_URL is not configured.");
  }
  const pgModule = (await import("pg" as string)) as {
    Pool: new (config: { connectionString: string }) => PgPoolLike;
  };
  return new pgModule.Pool({ connectionString });
}

/**
 * Validates DATABASE_URL, creates the pool, and verifies the connected role is
 * non-superuser / non-BYPASSRLS before returning a ready adapter.
 */
export async function initializePostgresAdapter(options: {
  readonly connectionString?: string | undefined;
  readonly env: "uat" | "production";
  readonly allowInsecureDb?: boolean;
}): Promise<{
  readonly pool: PgPoolLike;
  readonly adapter: PostgresTrustGateAdapter;
  readonly roleName: string;
} | null> {
  const validatedUrl = validateDatabaseUrl(options.connectionString, {
    env: options.env,
    ...(options.allowInsecureDb !== undefined
      ? { allowInsecureDb: options.allowInsecureDb }
      : {}),
  });
  if (!validatedUrl) {
    return null;
  }
  const pool = await createPgPoolFromEnv(validatedUrl);
  try {
    const { role_name } = await validatePostgresRuntimeRole(pool);
    return {
      pool,
      adapter: new PostgresTrustGateAdapter(pool),
      roleName: role_name,
    };
  } catch (err) {
    await pool.end?.().catch(() => undefined);
    throw err;
  }
}
