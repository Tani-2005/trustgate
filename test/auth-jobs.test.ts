import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import {
  assertMakerCheckerSegregation,
  assertRoleAllowed,
  signHs256Jwt,
  verifyHs256Jwt,
} from "../src/auth.ts";
import { createTrustGateRuntime } from "../src/api.ts";
import {
  computeBreachSlaSummary,
  findMinorToAdultTransitions,
  runRetentionExpiryJob,
} from "../src/jobs.ts";
import { InMemoryTrustGateStore, TrustGateError } from "../src/store.ts";

describe("Signed HS256 JWT, RBAC & Maker-Checker Segregation", () => {
  const secret = "unit-test-jwt-secret-32chars-min";

  it("verifies valid HS256 JWT and rejects forged or expired tokens", () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const valid = signHs256Jwt(
      { tenant_id: "bank-001", sub: "checker-1", role: "checker", exp: nowSec + 300 },
      secret,
    );
    const claims = verifyHs256Jwt(valid, secret);
    assert.equal(claims.tenant_id, "bank-001");
    assert.equal(claims.role, "checker");

    assert.throws(() => verifyHs256Jwt(valid, "wrong-secret"), (err: unknown) => {
      return err instanceof TrustGateError && err.code === "invalid_jwt_signature";
    });

    const expired = signHs256Jwt(
      { tenant_id: "bank-001", sub: "checker-1", exp: nowSec - 10 },
      secret,
    );
    assert.throws(() => verifyHs256Jwt(expired, secret), (err: unknown) => {
      return err instanceof TrustGateError && err.code === "jwt_expired";
    });
  });

  it("blocks viewer role mutations and maker approving own pending consent over HTTP", async () => {
    const runtime = createTrustGateRuntime({ jwtSecret: secret, env: "uat" });
    const server = createServer((req, res) => void runtime.handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr === "object");
    const base = `http://127.0.0.1:${addr.port}`;

    try {
      const nowSec = Math.floor(Date.now() / 1000);
      const viewerJwt = signHs256Jwt(
        { tenant_id: "bank-001", sub: "auditor-1", role: "viewer", exp: nowSec + 300 },
        secret,
      );
      const viewerWithdraw = await fetch(`${base}/v1/consents/C-5001/withdraw`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${viewerJwt}`,
          "Content-Type": "application/json",
          "Idempotency-Key": "rbac-viewer-01",
        },
        body: JSON.stringify({}),
      });
      assert.equal(viewerWithdraw.status, 403);
      const viewerErr = (await viewerWithdraw.json()) as { code: string };
      assert.equal(viewerErr.code, "insufficient_role");

      // Maker creates pending print consent for ACCOUNT_INSIGHTS? Use AEPS_BIOMETRIC (print_handover only).
      const noticeRes = await fetch(
        `${base}/v1/notices/current?purpose=AEPS_BIOMETRIC&lang=en`,
        { headers: { "X-Tenant-Id": "bank-001" } },
      );
      const notice = (await noticeRes.json()) as { id: string };
      const makerJwt = signHs256Jwt(
        { tenant_id: "bank-001", sub: "officer-maker-1", role: "officer", exp: nowSec + 300 },
        secret,
      );
      const createRes = await fetch(`${base}/v1/consents`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${makerJwt}`,
          "Content-Type": "application/json",
          "Idempotency-Key": "maker-create-01",
        },
        body: JSON.stringify({
          principal_id: "100234",
          purpose_code: "AEPS_BIOMETRIC",
          notice_id: notice.id,
          channel: "print_handover",
          explicit_consent_checked: true,
        }),
      });
      assert.equal(createRes.status, 201);
      const created = (await createRes.json()) as { consent: { id: string } };

      // Same maker trying to approve their own consent -> 403 maker_checker_violation.
      const checkerSameJwt = signHs256Jwt(
        { tenant_id: "bank-001", sub: "officer-maker-1", role: "checker", exp: nowSec + 300 },
        secret,
      );
      const selfApprove = await fetch(
        `${base}/v1/consents/${created.consent.id}/approve`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${checkerSameJwt}`,
            "Content-Type": "application/json",
            "Idempotency-Key": "self-approve-01",
          },
          body: JSON.stringify({ checker_id: "officer-maker-1" }),
        },
      );
      assert.equal(selfApprove.status, 403);
      const selfErr = (await selfApprove.json()) as { code: string };
      assert.equal(selfErr.code, "maker_checker_violation");

      // Different checker approves -> 200 OK.
      const diffCheckerJwt = signHs256Jwt(
        { tenant_id: "bank-001", sub: "checker-2", role: "checker", exp: nowSec + 300 },
        secret,
      );
      const okApprove = await fetch(
        `${base}/v1/consents/${created.consent.id}/approve`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${diffCheckerJwt}`,
            "Content-Type": "application/json",
            "Idempotency-Key": "checker-approve-02",
          },
          body: JSON.stringify({ checker_id: "checker-2" }),
        },
      );
      assert.equal(okApprove.status, 200);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("enforces pure role and maker-checker helpers", () => {
    assert.throws(() => assertRoleAllowed("officer", ["checker", "dpo"], "approve"));
    assert.doesNotThrow(() => assertRoleAllowed("checker", ["checker", "dpo"], "approve"));
    assert.throws(() => assertMakerCheckerSegregation("OFF-1", "off-1"));
    assert.doesNotThrow(() => assertMakerCheckerSegregation("OFF-1", "CHK-2"));
  });
});

describe("DPDP lifecycle jobs (retention expiry, minor-to-adult, CERT-In 6h SLA)", () => {
  it("expires active consents past expires_at and enqueues erasure tasks", () => {
    let now = new Date("2028-01-01T00:00:00Z");
    const store = new InMemoryTrustGateStore({ clock: () => now });
    const result = runRetentionExpiryJob(store, "bank-001", ["prin-100234"]);
    assert.ok(result.expired_consent_ids.includes("C-5001"));
    assert.ok(result.expired_consent_ids.includes("C-5005"));
    assert.equal(result.erasure_task_ids.length, result.expired_consent_ids.length);
    assert.equal(store.getConsentById("bank-001", "C-5001").status, "expired");
    assert.equal(store.checkConsent("bank-001", "100234", "MARKETING_WHATSAPP").body.allowed, false);
  });

  it("flags minors turning 18 for reconsent_as_adult without auto-granting", () => {
    const candidates = findMinorToAdultTransitions(
      [
        { id: "p-1", cbs_customer_id: "2001", dob: "2008-12-30", is_minor: true },
        { id: "p-2", cbs_customer_id: "2002", dob: "2010-05-01", is_minor: true },
        { id: "p-3", cbs_customer_id: "2003", dob: "1990-01-01", is_minor: false },
      ],
      new Date("2026-12-31T00:00:00Z"),
    );
    assert.equal(candidates.length, 1);
    assert.equal(candidates[0]?.principal_id, "p-1");
    assert.equal(candidates[0]?.action_required, "reconsent_as_adult");
  });

  it("computes parallel CERT-In 6h and DPDP 72h breach SLA alerts honoring extension_until", () => {
    const summary = computeBreachSlaSummary(
      {
        aware_at: "2026-12-29T00:00:00Z",
        board_report_due_at: "2027-01-01T00:00:00Z",
        extension_until: "2027-01-02T00:00:00Z",
        board_initial_sent_at: null,
        board_report_sent_at: null,
      },
      new Date("2026-12-31T02:00:00Z"), // 50 hours elapsed
    );
    assert.equal(summary.cert_in_overdue, true);
    assert.equal(summary.effective_due_at, "2027-01-02T00:00:00Z");
    assert.deepEqual(summary.dpdp_alerts, ["24h", "48h"]);
  });
});
