import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createTrustGateRuntime } from "../src/api.ts";
import { signCmWebhookPayload } from "../src/rails.ts";
import {
  PostgresRuntimeConfigError,
  PostgresTrustGateAdapter,
  createPgPoolFromEnv,
  validateDatabaseUrl,
  validatePostgresRuntimeRole,
  type PgPoolLike,
} from "../src/pg-store.ts";
import { TrustGateError } from "../src/store.ts";

describe("Startup fail-fast PostgreSQL config validation", () => {
  it("refuses to fall back to in-memory store when DATABASE_URL is missing in production", () => {
    assert.throws(
      () => validateDatabaseUrl(undefined, { env: "production" }),
      PostgresRuntimeConfigError,
    );
    assert.equal(validateDatabaseUrl(undefined, { env: "uat" }), null);
  });

  it("enforces TLS sslmode in production unless allowInsecureDb is explicitly true", () => {
    assert.throws(
      () =>
        validateDatabaseUrl("postgres://trustgate_app:pw@db.internal:5432/trustgate", {
          env: "production",
        }),
      PostgresRuntimeConfigError,
    );
    assert.throws(
      () =>
        validateDatabaseUrl(
          "postgres://trustgate_app:pw@db.internal:5432/trustgate?sslmode=disable",
          { env: "production" },
        ),
      PostgresRuntimeConfigError,
    );
    assert.ok(
      validateDatabaseUrl(
        "postgres://trustgate_app:pw@db.internal:5432/trustgate?sslmode=verify-full",
        { env: "production" },
      ),
    );
    assert.ok(
      validateDatabaseUrl("postgres://trustgate_app:pw@127.0.0.1:5432/trustgate", {
        env: "production",
        allowInsecureDb: true,
      }),
    );
  });

  it("rejects SUPERUSER and BYPASSRLS database roles", async () => {
    const superPool: PgPoolLike = {
      query: async () => ({
        rows: [{ role_name: "postgres", rolsuper: true, rolbypassrls: true }],
        rowCount: 1,
      }),
      connect: async () => {
        throw new Error("unused");
      },
    };
    await assert.rejects(
      () => validatePostgresRuntimeRole(superPool),
      PostgresRuntimeConfigError,
    );

    const bypassPool: PgPoolLike = {
      query: async () => ({
        rows: [{ role_name: "admin_rw", rolsuper: false, rolbypassrls: true }],
        rowCount: 1,
      }),
      connect: async () => {
        throw new Error("unused");
      },
    };
    await assert.rejects(
      () => validatePostgresRuntimeRole(bypassPool),
      PostgresRuntimeConfigError,
    );

    const appPool: PgPoolLike = {
      query: async () => ({
        rows: [{ role_name: "trustgate_app", rolsuper: false, rolbypassrls: false }],
        rowCount: 1,
      }),
      connect: async () => {
        throw new Error("unused");
      },
    };
    const info = await validatePostgresRuntimeRole(appPool);
    assert.equal(info.role_name, "trustgate_app");
  });
});

const liveDbUrl = process.env["DATABASE_URL"];

describe(
  "Live PostgreSQL 16 runtime transaction parity (trustgate_app)",
  { skip: !liveDbUrl ? "DATABASE_URL not set (runs in CI postgres-invariants job)" : false },
  () => {
    it("enforces RLS cross-tenant isolation, idempotency, CM replay guard, atomic withdrawal, renewal, and audit chain", async () => {
      const pool = await createPgPoolFromEnv(liveDbUrl);
      try {
        // 1. Must be running under non-superuser trustgate_app role.
        const role = await validatePostgresRuntimeRole(pool);
        assert.equal(role.role_name, "trustgate_app");

        const adapter = new PostgresTrustGateAdapter(pool);

        // 2. Customer 100234 visible to bank-001, invisible (404) to bank-002.
        const hub = await adapter.getPrincipalConsentHub("bank-001", "100234");
        assert.equal(hub.principal.cbs_customer_id, "100234");
        assert.equal(hub.consents.length, 5);
        assert.equal(hub.notice_only_items.length, 3);

        await assert.rejects(
          () => adapter.getPrincipalConsentHub("bank-002", "100234"),
          (err: unknown) => err instanceof TrustGateError && err.statusCode === 404,
        );

        // 3. Idempotency replay scoped per tenant.
        await adapter.setIdempotency({
          tenant_id: "bank-001",
          key: "idem-ci-001",
          method: "POST",
          path: "/v1/consents",
          request_hash: "a".repeat(64),
          status_code: 201,
          response_json: { ok: true },
          created_at: new Date().toISOString(),
        });
        const replayB1 = await adapter.getIdempotency("bank-001", "idem-ci-001");
        assert.equal(replayB1?.status_code, 201);
        const replayB2 = await adapter.getIdempotency("bank-002", "idem-ci-001");
        assert.equal(replayB2, null);

        // 4. Consent Manager replay guard scoped per tenant.
        assert.equal(await adapter.hasCmReplay("bank-001", "cm-nonce-ci-1"), false);
        await adapter.recordCmReplay("bank-001", "cm-nonce-ci-1");
        assert.equal(await adapter.hasCmReplay("bank-001", "cm-nonce-ci-1"), true);
        assert.equal(await adapter.hasCmReplay("bank-002", "cm-nonce-ci-1"), false);

        // 5. Hot-path check: active C-5001 allowed, AML_SCREENING legal_obligation.
        const chkBefore = await adapter.checkConsent(
          "bank-001",
          "100234",
          "MARKETING_WHATSAPP",
        );
        assert.equal(chkBefore.body.allowed, true);
        assert.equal(chkBefore.body.consent_id, "C-5001");

        const chkAml = await adapter.checkConsent("bank-001", "100234", "AML_SCREENING");
        assert.equal(chkAml.body.allowed, true);
        assert.equal(chkAml.body.basis, "legal_obligation");

        // 6. Atomic withdrawal bumps epoch, inserts erasure_task + outbox + audit_log.
        const wd = await adapter.withdrawConsentAtomic(
          "bank-001",
          "C-5001",
          "OFF-104",
          "er-rt-1",
          "aud-rt-1",
        );
        assert.equal(wd.consent.status, "withdrawn");
        assert.ok(wd.newEpoch >= 2);

        const chkAfter = await adapter.checkConsent(
          "bank-001",
          "100234",
          "MARKETING_WHATSAPP",
        );
        assert.equal(chkAfter.body.allowed, false);

        // 7. Legal hold validation & persistence on erasure task.
        await assert.rejects(() =>
          adapter.updateErasureTask(
            "bank-001",
            "er-rt-1",
            { status: "held", held_by_rule_id: "lh-pmla-5yr", hold_reason: "   " },
            "OFF-104",
            "aud-rt-bad",
          ),
        );
        const held = await adapter.updateErasureTask(
          "bank-001",
          "er-rt-1",
          {
            status: "held",
            held_by_rule_id: "lh-pmla-5yr",
            hold_reason: "PMLA 5-year retention",
          },
          "OFF-104",
          "aud-rt-2",
        );
        assert.equal(held.status, "held");

        // 8. Approve pending C-5002 & renew expired C-5003 -> C-5006 cleanly.
        const app = await adapter.approveConsentAtomic(
          "bank-001",
          "C-5002",
          "OFF-104",
          "2027-12-31T00:00:00Z",
          "aud-rt-3",
        );
        assert.equal(app.consent.status, "active");

        const renewed = await adapter.createConsent("bank-001", {
          id: "C-5006",
          principal_id: "prin-100234",
          purpose_id: "pur-cb",
          purpose_code: "CREDIT_BUREAU_ENQUIRY",
          notice_id: "not-cb-v14-en",
          status: "active",
          channel: "otp",
          source: "direct",
          supersedes_consent_id: "C-5003",
          expires_at: "2027-06-30T00:00:00Z",
          actor: "OFF-104",
          audit_entry_id: "aud-rt-4",
        });
        assert.equal(renewed.consent.id, "C-5006");

        // 9. Canonical SHA-256 audit chain verifies cleanly end-to-end from genesis.
        const verify = await adapter.verifyAuditChain("bank-001");
        assert.equal(verify.valid, true);
        assert.equal(verify.checked_count, 4);

        // 10. HTTP-level cutover test: createTrustGateRuntime delegates directly to pgAdapter.
        const cmSecret = "ci-cm-webhook-secret-123";
        const runtime = createTrustGateRuntime({
          pgAdapter: adapter,
          env: "production",
          cmWebhookSecret: cmSecret,
        });
        const server = createServer((req, res) => void runtime.handler(req, res));
        await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
        const addr = server.address();
        assert.ok(addr && typeof addr === "object");
        const base = `http://127.0.0.1:${addr.port}`;
        try {
          const hubRes = await fetch(`${base}/v1/principals/100234/consents`, {
            headers: { "X-Tenant-Id": "bank-001" },
          });
          assert.equal(hubRes.status, 200);
          const hubJson = (await hubRes.json()) as { consents: Array<{ id: string; status: string }> };
          assert.equal(hubJson.consents.find((c) => c.id === "C-5001")?.status, "withdrawn");
          assert.equal(hubJson.consents.find((c) => c.id === "C-5006")?.status, "active");

          // bank-002 is not seeded in db/seed.sql -> fail-closed 403 unknown_tenant at auth gate
          // (and RLS returns 0 rows / 404 inside getPrincipalConsentHub directly).
          const crossRes = await fetch(`${base}/v1/principals/100234/consents`, {
            headers: { "X-Tenant-Id": "bank-002" },
          });
          assert.equal(crossRes.status, 403);

          const audRes = await fetch(`${base}/v1/audit/verify`, {
            headers: { "X-Tenant-Id": "bank-001" },
          });
          assert.equal(audRes.status, 200);
          const audJson = (await audRes.json()) as { valid: boolean; checked_count: number };
          assert.equal(audJson.valid, true);
          assert.equal(audJson.checked_count, 4);

          // 11. Consent Manager webhook over HTTP backed by PostgreSQL cm_replay_guard.
          const tsNow = new Date().toISOString();
          const grantBody = JSON.stringify({
            artefact_id: "CM-ART-CI-1001",
            principal_id: "100234",
            purpose_code: "MARKETING_WHATSAPP",
            action: "grant",
            notice_version: "v2.1-en",
            issued_at: tsNow,
          });
          const grantSig1 = signCmWebhookPayload(grantBody, tsNow, "nonce-ci-g1", cmSecret);
          const cmGrant1 = await fetch(`${base}/v1/consent-manager/artefacts`, {
            method: "POST",
            headers: {
              "X-Tenant-Id": "bank-001",
              "Content-Type": "application/json",
              "Idempotency-Key": "cm-grant-idem-01",
              "X-CM-Timestamp": tsNow,
              "X-CM-Nonce": "nonce-ci-g1",
              "X-CM-Signature": grantSig1,
            },
            body: grantBody,
          });
          assert.equal(cmGrant1.status, 202);
          const cmGrantJson = (await cmGrant1.json()) as {
            consent: { source: string; status: string };
          };
          assert.equal(cmGrantJson.consent.source, "consent_manager");
          assert.equal(cmGrantJson.consent.status, "active");

          // Same signed artefact with fresh Idempotency-Key MUST be blocked by Postgres cm_replay_guard.
          const cmReplay1 = await fetch(`${base}/v1/consent-manager/artefacts`, {
            method: "POST",
            headers: {
              "X-Tenant-Id": "bank-001",
              "Content-Type": "application/json",
              "Idempotency-Key": "cm-grant-idem-02",
              "X-CM-Timestamp": tsNow,
              "X-CM-Nonce": "nonce-ci-g1",
              "X-CM-Signature": grantSig1,
            },
            body: grantBody,
          });
          assert.equal(cmReplay1.status, 409);

          // Fresh nonce reusing same artefact_id MUST also be blocked by Postgres cm_replay_guard.
          const grantSig2 = signCmWebhookPayload(grantBody, tsNow, "nonce-ci-g2", cmSecret);
          const cmReplay2 = await fetch(`${base}/v1/consent-manager/artefacts`, {
            method: "POST",
            headers: {
              "X-Tenant-Id": "bank-001",
              "Content-Type": "application/json",
              "Idempotency-Key": "cm-grant-idem-03",
              "X-CM-Timestamp": tsNow,
              "X-CM-Nonce": "nonce-ci-g2",
              "X-CM-Signature": grantSig2,
            },
            body: grantBody,
          });
          assert.equal(cmReplay2.status, 409);

          // Signed withdraw artefact flips consent back to withdrawn in Postgres.
          const wdBody = JSON.stringify({
            artefact_id: "CM-ART-CI-1002",
            principal_id: "100234",
            purpose_code: "MARKETING_WHATSAPP",
            action: "withdraw",
            notice_version: "v2.1-en",
            issued_at: tsNow,
          });
          const wdSig = signCmWebhookPayload(wdBody, tsNow, "nonce-ci-w1", cmSecret);
          const cmWithdraw = await fetch(`${base}/v1/consent-manager/artefacts`, {
            method: "POST",
            headers: {
              "X-Tenant-Id": "bank-001",
              "Content-Type": "application/json",
              "Idempotency-Key": "cm-wd-idem-01",
              "X-CM-Timestamp": tsNow,
              "X-CM-Nonce": "nonce-ci-w1",
              "X-CM-Signature": wdSig,
            },
            body: wdBody,
          });
          assert.equal(cmWithdraw.status, 202);
          const chkAfterCmWd = await adapter.checkConsent(
            "bank-001",
            "100234",
            "MARKETING_WHATSAPP",
          );
          assert.equal(chkAfterCmWd.body.allowed, false);

          const uatBlocked = await fetch(`${base}/v1/audit/tamper`, {
            method: "POST",
            headers: {
              "X-Tenant-Id": "bank-001",
              "Content-Type": "application/json",
              "Idempotency-Key": "pg-prod-block-01",
            },
            body: JSON.stringify({ audit_id: "aud-rt-1", field: "action", new_value: "x" }),
          });
          assert.equal(uatBlocked.status, 403);
        } finally {
          await new Promise<void>((resolve) => server.close(() => resolve()));
        }
      } finally {
        await pool.end?.();
      }
    });
  },
);
