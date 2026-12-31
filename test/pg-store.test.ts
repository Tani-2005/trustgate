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
});
