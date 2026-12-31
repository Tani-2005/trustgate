import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  PostgresTrustGateAdapter,
  withTenantTransaction,
  type PgClientLike,
  type PgPoolLike,
  type PgQueryResult,
} from "../src/pg-store.ts";

interface QueryLog {
  sql: string;
  params: readonly unknown[] | undefined;
}

function makeFakePool(
  handler: (sql: string, params?: readonly unknown[]) => PgQueryResult,
): { pool: PgPoolLike; log: QueryLog[]; released: () => number } {
  const log: QueryLog[] = [];
  let released = 0;

  const client: PgClientLike = {
    async query<Row = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<Row>> {
      log.push({ sql, params });
      return handler(sql, params) as PgQueryResult<Row>;
    },
    release() {
      released += 1;
    },
  };

  const pool: PgPoolLike = {
    async query<Row = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<Row>> {
      log.push({ sql, params });
      return handler(sql, params) as PgQueryResult<Row>;
    },
    async connect() {
      return client;
    },
  };

  return { pool, log, released: () => released };
}

describe("PostgresTrustGateAdapter (RLS & fail-closed invariants)", () => {
  it("sets transaction-local app.tenant_id and rolls back on error", async () => {
    const { pool, log, released } = makeFakePool(() => ({ rows: [], rowCount: 0 }));

    await assert.rejects(() =>
      withTenantTransaction(pool, "bank-001", async () => {
        throw new Error("boom");
      }),
    );

    assert.equal(log[0]?.sql, "BEGIN");
    assert.match(log[1]?.sql ?? "", /set_config\('app\.tenant_id'/);
    assert.deepEqual(log[1]?.params, ["bank-001"]);
    assert.equal(log[2]?.sql, "ROLLBACK");
    assert.equal(released(), 1);
  });

  it("rejects empty tenant context before acquiring a connection", async () => {
    let connected = false;
    const pool: PgPoolLike = {
      query: async () => ({ rows: [], rowCount: 0 }),
      connect: async () => {
        connected = true;
        return { query: async () => ({ rows: [], rowCount: 0 }) };
      },
    };
    await assert.rejects(() => withTenantTransaction(pool, "   ", async () => null));
    assert.equal(connected, false);
  });

  it("fails closed with 503 allowed=false when PostgreSQL is unreachable", async () => {
    const failingPool: PgPoolLike = {
      query: async () => {
        throw new Error("ECONNREFUSED");
      },
      connect: async () => {
        throw new Error("ECONNREFUSED");
      },
    };
    const adapter = new PostgresTrustGateAdapter(failingPool);
    const res = await adapter.checkConsent("bank-001", "100234", "MARKETING_WHATSAPP");
    assert.equal(res.statusCode, 503);
    assert.equal(res.body.allowed, false);
    assert.equal(res.body.reason, "service_unavailable");
  });

  it("caches allowed=true by epoch key and returns statutory legal_obligation directly", async () => {
    let consentQueries = 0;
    const { pool } = makeFakePool((sql, params) => {
      if (sql.includes("FROM purpose") && params?.[0] === "AML_SCREENING") {
        return { rows: [{ id: "pur-aml", legal_basis: "legal_obligation" }], rowCount: 1 };
      }
      if (sql.includes("FROM purpose")) {
        return { rows: [{ id: "pur-mkt", legal_basis: "consent" }], rowCount: 1 };
      }
      if (sql.includes("FROM data_principal")) {
        return { rows: [{ id: "prin-100234", cache_epoch: 1 }], rowCount: 1 };
      }
      if (sql.includes("FROM consent c")) {
        consentQueries += 1;
        return {
          rows: [{ id: "C-5001", status: "active", version: "v2.1-en", expires_at: null }],
          rowCount: 1,
        };
      }
      return { rows: [], rowCount: 0 };
    });

    const adapter = new PostgresTrustGateAdapter(pool);
    const aml = await adapter.checkConsent("bank-001", "100234", "AML_SCREENING");
    assert.equal(aml.body.allowed, true);
    assert.equal(aml.body.basis, "legal_obligation");

    const first = await adapter.checkConsent("bank-001", "100234", "MARKETING_WHATSAPP");
    const second = await adapter.checkConsent("bank-001", "100234", "MARKETING_WHATSAPP");
    assert.equal(first.body.allowed, true);
    assert.equal(second.body.consent_id, "C-5001");
    assert.equal(consentQueries, 1);
  });

  it("withdrawConsentAtomic bumps epoch, inserts erasure_task, outbox_event, and audit_log in one tx", async () => {
    const { pool, log } = makeFakePool((sql) => {
      if (sql.startsWith("UPDATE consent c")) {
        return {
          rows: [
            {
              id: "C-5001",
              principal_id: "prin-100234",
              purpose_id: "pur-mkt",
              purpose_code: "MARKETING_WHATSAPP",
              purpose_title: "WhatsApp promotional offers",
              channel: "whatsapp",
              source: "direct",
              cm_artefact_ref: null,
              supersedes_consent_id: null,
              notice_version: "v2.1-en",
              granted_at: "2026-12-01T10:00:00Z",
              withdrawn_at: "2026-12-31T05:00:00Z",
              expires_at: "2027-12-01T10:00:00Z",
              notification_flagged: false,
            },
          ],
          rowCount: 1,
        };
      }
      if (sql.startsWith("UPDATE data_principal")) {
        return { rows: [{ cache_epoch: 2 }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const adapter = new PostgresTrustGateAdapter(pool);
    const out = await adapter.withdrawConsentAtomic(
      "bank-001",
      "C-5001",
      "OFF-104",
      "er-100",
      "aud-100",
    );
    assert.equal(out.newEpoch, 2);
    assert.equal(out.consent.status, "withdrawn");
    assert.ok(log.some((q) => q.sql.includes("INSERT INTO erasure_task")));
    assert.ok(log.some((q) => q.sql.includes("INSERT INTO outbox_event")));
    assert.ok(log.some((q) => q.sql.includes("INSERT INTO audit_log")));
    assert.equal(log[log.length - 1]?.sql, "COMMIT");
  });

  it("supports full CRUD parity under RLS transactions (hub, create/approve, erasure, rights, breach, idempotency, replay)", async () => {
    const { pool, log } = makeFakePool((sql) => {
      if (sql.includes("FROM data_principal")) {
        return {
          rows: [
            {
              id: "prin-100234",
              cbs_customer_id: "100234",
              masked_mobile: "******7019",
              language: "en",
              kyc_status: "verified",
              is_minor: false,
              cache_epoch: 2,
            },
          ],
          rowCount: 1,
        };
      }
      if (sql.includes("LEFT JOIN legal_hold_rule")) {
        return {
          rows: [
            {
              purpose_code: "AML_SCREENING",
              title: "AML screening",
              law_ref: "PMLA 2002 Sec. 12 (5 Years)",
              description: "Statutory AML",
            },
          ],
          rowCount: 1,
        };
      }
      if (sql.startsWith("INSERT INTO consent (")) {
        return {
          rows: [
            {
              id: "C-5006",
              purpose_code: "CREDIT_BUREAU_ENQUIRY",
              purpose_title: "Credit bureau enquiry",
              status: "active",
              channel: "otp",
              source: "direct",
              cm_artefact_ref: null,
              supersedes_consent_id: "C-5003",
              notice_version: "v1.4-en",
              granted_at: "2026-12-31T05:00:00Z",
              withdrawn_at: null,
              expires_at: "2027-06-30T05:00:00Z",
              notification_flagged: false,
            },
          ],
          rowCount: 1,
        };
      }
      if (sql.startsWith("UPDATE consent c") && sql.includes("status = 'active'")) {
        return {
          rows: [
            {
              id: "C-5002",
              principal_id: "prin-100234",
              purpose_code: "CO_LENDING_SHARING",
              purpose_title: "Co-lending",
              channel: "print_handover",
              source: "direct",
              cm_artefact_ref: null,
              supersedes_consent_id: null,
              notice_version: "v1.0-en",
              granted_at: "2026-12-31T05:00:00Z",
              withdrawn_at: null,
              expires_at: "2027-12-31T05:00:00Z",
              notification_flagged: false,
            },
          ],
          rowCount: 1,
        };
      }
      if (sql.startsWith("UPDATE data_principal")) {
        return { rows: [{ cache_epoch: 3 }], rowCount: 1 };
      }
      if (sql.startsWith("INSERT INTO rights_request")) {
        return {
          rows: [
            {
              id: "rr-1",
              principal_id: "prin-100234",
              type: "access",
              status: "open",
              summary: "Copy of records",
              received_at: "2026-12-31T05:00:00Z",
              due_at: "2027-03-31T05:00:00Z",
              closed_at: null,
              resolution_note: null,
            },
          ],
          rowCount: 1,
        };
      }
      if (sql.startsWith("INSERT INTO breach_case")) {
        return {
          rows: [
            {
              id: "br-1",
              title: "SMS outage incident",
              severity: "high",
              aware_at: "2026-12-31T05:00:00Z",
              affected_count: 10,
              board_initial_sent_at: null,
              individuals_intimated_at: null,
              board_report_due_at: "2027-01-03T05:00:00Z",
              board_report_sent_at: null,
              extension_until: null,
              status: "open",
            },
          ],
          rowCount: 1,
        };
      }
      if (sql.includes("FROM cm_replay_guard")) {
        return { rows: [{ "?column?": 1 }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const adapter = new PostgresTrustGateAdapter(pool);
    const hub = await adapter.getPrincipalConsentHub("bank-001", "100234");
    assert.equal(hub.principal.cbs_customer_id, "100234");
    assert.equal(hub.notice_only_items[0]?.purpose_code, "AML_SCREENING");

    const created = await adapter.createConsent("bank-001", {
      id: "C-5006",
      principal_id: "prin-100234",
      purpose_id: "pur-cb",
      purpose_code: "CREDIT_BUREAU_ENQUIRY",
      notice_id: "not-cb-v14-en",
      status: "active",
      channel: "otp",
      source: "direct",
      supersedes_consent_id: "C-5003",
      actor: "OFF-104",
      audit_entry_id: "aud-create-1",
    });
    assert.equal(created.consent.id, "C-5006");
    assert.equal(created.newEpoch, 3);

    const approved = await adapter.approveConsentAtomic(
      "bank-001",
      "C-5002",
      "OFF-104",
      "2027-12-31T05:00:00Z",
      "aud-app-1",
    );
    assert.equal(approved.consent.status, "active");

    await assert.rejects(() =>
      adapter.updateErasureTask(
        "bank-001",
        "er-1",
        { status: "held", held_by_rule_id: "lh-pmla-5yr", hold_reason: "   " },
        "OFF-104",
        "aud-er-1",
      ),
    );

    const rr = await adapter.createRightsRequest("bank-001", {
      id: "rr-1",
      principal_id: "prin-100234",
      type: "access",
      summary: "Copy of records",
      actor: "OFF-104",
      audit_entry_id: "aud-rr-1",
    });
    assert.equal(rr.status, "open");

    const br = await adapter.createBreachCase("bank-001", {
      id: "br-1",
      title: "SMS outage incident",
      severity: "high",
      aware_at: "2026-12-31T05:00:00Z",
      affected_count: 10,
      actor: "OFF-104",
      audit_entry_id: "aud-br-1",
    });
    assert.equal(br.status, "open");

    assert.equal(await adapter.hasCmReplay("bank-001", "nonce-1"), true);
    assert.ok(log.every((entry) => entry.sql !== "UPDATE consent_event"));
  });
});
