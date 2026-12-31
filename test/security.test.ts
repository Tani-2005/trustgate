import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import {
  createTrustGateRuntime,
  type TrustGateApiOptions,
} from "../src/api.ts";
import { signCmWebhookPayload } from "../src/rails.ts";
import { InMemoryTrustGateStore } from "../src/store.ts";
import type {
  ApiErrorPayload,
  ConsentCheckResponse,
  ConsentOutcomeView,
  NoticeView,
  WithdrawConsentResponse,
} from "../src/types.ts";

interface TestServer {
  readonly baseUrl: string;
  readonly store: InMemoryTrustGateStore;
  readonly cmWebhookSecret: string;
  readonly close: () => Promise<void>;
}

async function startServer(
  options: TrustGateApiOptions = {},
): Promise<TestServer> {
  const runtime = createTrustGateRuntime(options);
  const server: Server = createServer((req, res) => {
    void runtime.handler(req, res);
  });
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    store: runtime.store,
    cmWebhookSecret: runtime.cmWebhookSecret,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

let keySeq = 1;
function nextKey(prefix = "sec-key"): string {
  const key = `${prefix}-${keySeq}`;
  keySeq += 1;
  return key;
}

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString(
    "base64url",
  );
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.signature`;
}

async function requestJson<T>(
  baseUrl: string,
  path: string,
  init: {
    readonly method?: string;
    readonly tenantId?: string;
    readonly idempotencyKey?: string | null;
    readonly body?: unknown;
    readonly rawBody?: string;
    readonly headers?: Readonly<Record<string, string>>;
  } = {},
): Promise<{ readonly status: number; readonly headers: Headers; readonly data: T }> {
  const method = init.method ?? "GET";
  const headers: Record<string, string> = {
    ...(init.headers ?? {}),
  };
  if (init.tenantId !== undefined) {
    headers["X-Tenant-Id"] = init.tenantId;
  }
  if (method === "POST" || method === "PATCH") {
    headers["Content-Type"] = "application/json";
    if (init.idempotencyKey !== null) {
      headers["Idempotency-Key"] = init.idempotencyKey ?? nextKey();
    }
  }
  const serializedBody =
    init.rawBody !== undefined
      ? init.rawBody
      : init.body !== undefined
        ? JSON.stringify(init.body)
        : undefined;
  const fetchInit: RequestInit = {
    method,
    headers,
    ...(serializedBody !== undefined ? { body: serializedBody } : {}),
  };
  const res = await fetch(`${baseUrl}${path}`, fetchInit);
  const data = (await res.json()) as T;
  return { status: res.status, headers: res.headers, data };
}

describe("TrustGate Security Invariants Suite", () => {
  it("1. Multi-tenant isolation blocks cross-tenant reads, mutations, audit tamper, and erasure updates", async () => {
    const srv = await startServer();
    try {
      // bank-002 cannot read bank-001 principal 100234.
      const readOtherPrincipal = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/principals/100234/consents",
        { tenantId: "bank-002" },
      );
      assert.equal(readOtherPrincipal.status, 404);

      // bank-002 cannot withdraw C-5001 or approve C-5002.
      const withdrawOther = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/consents/C-5001/withdraw",
        { method: "POST", tenantId: "bank-002", body: { reason: "cross-tenant" } },
      );
      assert.equal(withdrawOther.status, 404);

      const approveOther = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/consents/C-5002/approve",
        {
          method: "POST",
          tenantId: "bank-002",
          body: { checker_id: "mallory" },
        },
      );
      assert.equal(approveOther.status, 404);

      // bank-002 cannot see bank-001 audit entries or tamper them.
      const b1Audit = await requestJson<{
        items: { id: string; tenant_id: string }[];
      }>(srv.baseUrl, "/v1/audit", { tenantId: "bank-001" });
      const b1AuditId = b1Audit.data.items[0]?.id;
      assert.ok(b1AuditId);

      const b2Audit = await requestJson<{
        items: { id: string; tenant_id: string }[];
      }>(srv.baseUrl, "/v1/audit", { tenantId: "bank-002" });
      assert.equal(b2Audit.status, 200);
      assert.equal(
        b2Audit.data.items.some((e) => e.tenant_id === "bank-001"),
        false,
      );
      assert.equal(
        b2Audit.data.items.some((e) => e.id === b1AuditId),
        false,
      );

      const tamperOther = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/audit/tamper",
        {
          method: "POST",
          tenantId: "bank-002",
          body: {
            audit_id: b1AuditId,
            field: "actor",
            new_value: "cross-tenant-tamper",
          },
        },
      );
      assert.equal(tamperOther.status, 404);

      // Create an erasure task in bank-001; bank-002 cannot update it.
      const task = srv.store.createErasureTask(
        "bank-001",
        "prin-100234",
        "C-5001",
        "system",
      );
      const patchOtherTask = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        `/v1/erasure-tasks/${task.id}`,
        {
          method: "PATCH",
          tenantId: "bank-002",
          body: { status: "done" },
        },
      );
      assert.equal(patchOtherTask.status, 404);

      // bank-001 cannot read/withdraw bank-002 consent C-9001.
      const b1WithdrawC9001 = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/consents/C-9001/withdraw",
        { method: "POST", tenantId: "bank-001", body: { reason: "cross-tenant" } },
      );
      assert.equal(b1WithdrawC9001.status, 404);
      assert.throws(
        () => srv.store.getConsentById("bank-001", "C-9001"),
        (err: unknown) =>
          err instanceof Error && "statusCode" in err && err.statusCode === 404,
      );
    } finally {
      await srv.close();
    }
  });

  it("2. Fail-closed tenant and JWT validation (401/403)", async () => {
    const srv = await startServer();
    try {
      // Missing X-Tenant-Id (and no Authorization) -> 401.
      const missing = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/principals/100234/consents",
      );
      assert.equal(missing.status, 401);
      assert.equal(missing.data.code, "missing_tenant");

      // Unknown tenant -> 403.
      const unknown = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/principals/100234/consents",
        { tenantId: "bank-999" },
      );
      assert.equal(unknown.status, 403);
      assert.equal(unknown.data.code, "unknown_tenant");

      // Malformed Bearer JWT -> 401.
      const malformedJwt = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/principals/100234/consents",
        {
          headers: { Authorization: "Bearer not-a-valid-jwt" },
        },
      );
      assert.equal(malformedJwt.status, 401);
      assert.equal(malformedJwt.data.code, "invalid_bearer_token");

      // Mismatched X-Tenant-Id vs JWT tenant_id claim -> 403.
      const mismatch = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/principals/100234/consents",
        {
          tenantId: "bank-001",
          headers: {
            Authorization: `Bearer ${makeFakeJwt({ tenant_id: "bank-002", sub: "user-1" })}`,
          },
        },
      );
      assert.equal(mismatch.status, 403);
      assert.equal(mismatch.data.code, "tenant_mismatch");
    } finally {
      await srv.close();
    }
  });

  it("3. Idempotency key invariants: missing/short 400, identical replay header, conflict 409", async () => {
    const srv = await startServer({ demoOtpCode: "334455" });
    try {
      const notice = await requestJson<NoticeView>(
        srv.baseUrl,
        "/v1/notices/current?purpose=CREDIT_BUREAU_ENQUIRY&lang=en",
        { tenantId: "bank-001" },
      );

      // Missing Idempotency-Key -> 400.
      const missingKey = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/consents",
        {
          method: "POST",
          tenantId: "bank-001",
          idempotencyKey: null,
          body: {
            principal_id: "100234",
            purpose_code: "CREDIT_BUREAU_ENQUIRY",
            notice_id: notice.data.id,
            channel: "otp",
            explicit_consent_checked: true,
          },
        },
      );
      assert.equal(missingKey.status, 400);
      assert.equal(missingKey.data.code, "missing_idempotency_key");

      // Too-short Idempotency-Key -> 400.
      const shortKey = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/consents",
        {
          method: "POST",
          tenantId: "bank-001",
          idempotencyKey: "short",
          body: {
            principal_id: "100234",
            purpose_code: "CREDIT_BUREAU_ENQUIRY",
            notice_id: notice.data.id,
            channel: "otp",
            explicit_consent_checked: true,
          },
        },
      );
      assert.equal(shortKey.status, 400);

      // First request creates consent.
      const key = "idem-replay-check-0001";
      const payload = {
        principal_id: "100234",
        purpose_code: "CREDIT_BUREAU_ENQUIRY",
        notice_id: notice.data.id,
        channel: "otp",
        explicit_consent_checked: true,
      };
      const first = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consents",
        { method: "POST", tenantId: "bank-001", idempotencyKey: key, body: payload },
      );
      assert.equal(first.status, 201);
      assert.equal(first.headers.get("x-idempotent-replay"), null);

      // Identical replay returns same body + X-Idempotent-Replay: true without duplicate consent.
      const replay = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consents",
        { method: "POST", tenantId: "bank-001", idempotencyKey: key, body: payload },
      );
      assert.equal(replay.status, 201);
      assert.equal(replay.headers.get("x-idempotent-replay"), "true");
      assert.deepEqual(replay.data, first.data);

      const cbConsents = srv.store
        .listConsentsForPrincipal("bank-001", "prin-100234")
        .filter((c) => c.purpose_id === "pur-cb");
      assert.equal(cbConsents.length, 2); // C-5003 + single newly created consent

      // Conflicting body reusing same key -> 409.
      const conflict = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/consents",
        {
          method: "POST",
          tenantId: "bank-001",
          idempotencyKey: key,
          body: {
            ...payload,
            proof_ref: "different-payload",
          },
        },
      );
      assert.equal(conflict.status, 409);
      assert.equal(conflict.data.code, "idempotency_key_conflict");
    } finally {
      await srv.close();
    }
  });

  it("4. Consent Manager webhook security: HMAC, timestamp skew, nonce replay, artefact replay", async () => {
    const fixedNow = new Date("2026-12-31T10:00:00.000Z");
    const store = new InMemoryTrustGateStore({ clock: () => fixedNow });
    const srv = await startServer({ store });
    try {
      const grantPayload = {
        artefact_id: "cm-art-1001",
        principal_id: "100234",
        purpose_code: "CREDIT_BUREAU_ENQUIRY",
        action: "grant",
        notice_version: "v1.4-en",
        issued_at: fixedNow.toISOString(),
      };
      const grantRaw = JSON.stringify(grantPayload);
      const freshTs = fixedNow.toISOString();
      const nonce1 = "cm-nonce-001";
      const validGrantSig = signCmWebhookPayload(
        grantRaw,
        freshTs,
        nonce1,
        srv.cmWebhookSecret,
      );

      // Invalid HMAC -> 401.
      const badSig = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/consent-manager/artefacts",
        {
          method: "POST",
          tenantId: "bank-001",
          rawBody: grantRaw,
          headers: {
            "X-CM-Signature": "deadbeef".repeat(8),
            "X-CM-Timestamp": freshTs,
            "X-CM-Nonce": "cm-nonce-badsig",
          },
        },
      );
      assert.equal(badSig.status, 401);
      assert.equal(badSig.data.code, "cm_signature_invalid");

      // Stale timestamp (>5 min skew) -> 401.
      const staleTs = new Date(fixedNow.getTime() - 6 * 60 * 1000).toISOString();
      const staleSig = signCmWebhookPayload(
        grantRaw,
        staleTs,
        "cm-nonce-stale",
        srv.cmWebhookSecret,
      );
      const staleRes = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/consent-manager/artefacts",
        {
          method: "POST",
          tenantId: "bank-001",
          rawBody: grantRaw,
          headers: {
            "X-CM-Signature": staleSig,
            "X-CM-Timestamp": staleTs,
            "X-CM-Nonce": "cm-nonce-stale",
          },
        },
      );
      assert.equal(staleRes.status, 401);
      assert.equal(staleRes.data.code, "cm_timestamp_invalid");

      // Valid signed grant -> 202.
      const grantRes = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consent-manager/artefacts",
        {
          method: "POST",
          tenantId: "bank-001",
          rawBody: grantRaw,
          headers: {
            "X-CM-Signature": validGrantSig,
            "X-CM-Timestamp": freshTs,
            "X-CM-Nonce": nonce1,
          },
        },
      );
      assert.equal(grantRes.status, 202);
      assert.equal(grantRes.data.consent.status, "active");

      // Replayed nonce -> 409.
      const replayNoncePayload = JSON.stringify({
        ...grantPayload,
        artefact_id: "cm-art-9999",
      });
      const replayNonceSig = signCmWebhookPayload(
        replayNoncePayload,
        freshTs,
        nonce1,
        srv.cmWebhookSecret,
      );
      const replayNonceRes = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/consent-manager/artefacts",
        {
          method: "POST",
          tenantId: "bank-001",
          rawBody: replayNoncePayload,
          headers: {
            "X-CM-Signature": replayNonceSig,
            "X-CM-Timestamp": freshTs,
            "X-CM-Nonce": nonce1,
          },
        },
      );
      assert.equal(replayNonceRes.status, 409);
      assert.equal(replayNonceRes.data.code, "cm_replay_detected");

      // Replayed artefact_id with fresh nonce -> 409.
      const nonce2 = "cm-nonce-002";
      const replayArtefactSig = signCmWebhookPayload(
        grantRaw,
        freshTs,
        nonce2,
        srv.cmWebhookSecret,
      );
      const replayArtefactRes = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/consent-manager/artefacts",
        {
          method: "POST",
          tenantId: "bank-001",
          rawBody: grantRaw,
          headers: {
            "X-CM-Signature": replayArtefactSig,
            "X-CM-Timestamp": freshTs,
            "X-CM-Nonce": nonce2,
          },
        },
      );
      assert.equal(replayArtefactRes.status, 409);
      assert.equal(replayArtefactRes.data.code, "cm_replay_detected");

      // Valid signed withdraw -> 202.
      const withdrawRaw = JSON.stringify({
        artefact_id: "cm-art-1002",
        principal_id: "100234",
        purpose_code: "CREDIT_BUREAU_ENQUIRY",
        action: "withdraw",
        notice_version: "v1.4-en",
        issued_at: fixedNow.toISOString(),
      });
      const nonce3 = "cm-nonce-003";
      const validWithdrawSig = signCmWebhookPayload(
        withdrawRaw,
        freshTs,
        nonce3,
        srv.cmWebhookSecret,
      );
      const withdrawRes = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consent-manager/artefacts",
        {
          method: "POST",
          tenantId: "bank-001",
          rawBody: withdrawRaw,
          headers: {
            "X-CM-Signature": validWithdrawSig,
            "X-CM-Timestamp": freshTs,
            "X-CM-Nonce": nonce3,
          },
        },
      );
      assert.equal(withdrawRes.status, 202);
      assert.equal(withdrawRes.data.consent.status, "withdrawn");
    } finally {
      await srv.close();
    }
  });

  it("5. Cache-epoch revocation race coherence: never returns stale allowed: true after withdrawal", async () => {
    const srv = await startServer();
    try {
      // Prime cache with allowed: true.
      const primed = await requestJson<ConsentCheckResponse>(
        srv.baseUrl,
        "/v1/consents/check?principal=100234&purpose=MARKETING_WHATSAPP",
        { tenantId: "bank-001" },
      );
      assert.equal(primed.status, 200);
      assert.equal(primed.data.allowed, true);
      assert.equal(primed.data.consent_id, "C-5001");
      assert.ok(srv.store.getCacheSize() >= 1);

      // Synchronously withdraw C-5001.
      const withdrawn = await requestJson<WithdrawConsentResponse>(
        srv.baseUrl,
        "/v1/consents/C-5001/withdraw",
        {
          method: "POST",
          tenantId: "bank-001",
          body: { reason: "Immediate revocation test" },
        },
      );
      assert.equal(withdrawn.status, 200);
      assert.ok(withdrawn.data.new_cache_epoch > 1);

      // Immediately re-check -> MUST return allowed: false.
      const after = await requestJson<ConsentCheckResponse>(
        srv.baseUrl,
        "/v1/consents/check?principal=100234&purpose=MARKETING_WHATSAPP",
        { tenantId: "bank-001" },
      );
      assert.equal(after.status, 200);
      assert.equal(after.data.allowed, false);
      assert.equal(after.data.consent_id, null);
    } finally {
      await srv.close();
    }
  });

  it("6. Terminal consent immutability: withdrawing or approving expired C-5003 or withdrawn C-5004 returns 409", async () => {
    const srv = await startServer();
    try {
      for (const terminalId of ["C-5003", "C-5004"]) {
        const withdrawRes = await requestJson<ApiErrorPayload>(
          srv.baseUrl,
          `/v1/consents/${terminalId}/withdraw`,
          {
            method: "POST",
            tenantId: "bank-001",
            body: { reason: "Should fail" },
          },
        );
        assert.equal(withdrawRes.status, 409);

        const approveRes = await requestJson<ApiErrorPayload>(
          srv.baseUrl,
          `/v1/consents/${terminalId}/approve`,
          {
            method: "POST",
            tenantId: "bank-001",
            body: { checker_id: "checker-1" },
          },
        );
        assert.equal(approveRes.status, 409);
      }
    } finally {
      await srv.close();
    }
  });

  it("7. UAT-only production guard blocks tamper and service-toggle endpoints with 403 uat_only_endpoint", async () => {
    const srv = await startServer({ env: "production" });
    try {
      const tamperRes = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/audit/tamper",
        {
          method: "POST",
          tenantId: "bank-001",
          body: { audit_id: "aud-1", field: "actor", new_value: "evil" },
        },
      );
      assert.equal(tamperRes.status, 403);
      assert.equal(tamperRes.data.code, "uat_only_endpoint");

      const toggleRes = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/admin/service-toggle",
        {
          method: "POST",
          tenantId: "bank-001",
          body: { enabled: false },
        },
      );
      assert.equal(toggleRes.status, 403);
      assert.equal(toggleRes.data.code, "uat_only_endpoint");
    } finally {
      await srv.close();
    }
  });

  it("8. Append-only runtime guard freezes consent events and audit entries", async () => {
    const srv = await startServer();
    try {
      // Trigger a consent mutation so consentEvents is populated.
      const res = await requestJson<WithdrawConsentResponse>(
        srv.baseUrl,
        "/v1/consents/C-5001/withdraw",
        {
          method: "POST",
          tenantId: "bank-001",
          body: { reason: "freeze check" },
        },
      );
      assert.equal(res.status, 200);

      const events = srv.store.listConsentEvents("bank-001");
      assert.ok(events.length > 0);
      for (const ev of events) {
        assert.equal(Object.isFrozen(ev), true);
        assert.equal(Object.isFrozen(ev.payload_json), true);
      }

      const auditEntries = srv.store.listAuditEntries("bank-001");
      assert.ok(auditEntries.length > 0);
      for (const entry of auditEntries) {
        assert.equal(Object.isFrozen(entry), true);
        assert.equal(Object.isFrozen(entry.metadata_json), true);
      }
    } finally {
      await srv.close();
    }
  });
});
