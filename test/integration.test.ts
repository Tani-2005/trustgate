import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import {
  createTrustGateRuntime,
  type TrustGateApiOptions,
} from "../src/api.ts";
import type { AuditVerifyResult } from "../src/audit.ts";
import {
  advanceProcessorAck,
  computeBreachAlerts,
  drainOutbox,
} from "../src/outbox.ts";
import {
  OTP_TTL_MS,
  WA_TIMEOUT_MS,
  retryPendingNotifications,
} from "../src/rails.ts";
import { InMemoryTrustGateStore } from "../src/store.ts";
import type {
  ApiErrorPayload,
  BreachCaseView,
  ConsentCheckResponse,
  ConsentOutcomeView,
  ErasureTaskView,
  NoticeView,
  NotificationDeliveryRecord,
  PrincipalConsentHubView,
  PurposeAdvisorApiResult,
  RightsRequestView,
  WithdrawConsentResponse,
} from "../src/types.ts";
import type { ValidatorResult } from "../src/validator.ts";

interface TestServer {
  readonly baseUrl: string;
  readonly store: InMemoryTrustGateStore;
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
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    store: runtime.store,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

let keyCounter = 1;
function nextKey(prefix = "int-key"): string {
  const key = `${prefix}-${keyCounter}`;
  keyCounter += 1;
  return key;
}

async function requestJson<T>(
  baseUrl: string,
  path: string,
  init: {
    readonly method?: string;
    readonly tenantId?: string;
    readonly idempotencyKey?: string;
    readonly body?: unknown;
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
    headers["Idempotency-Key"] = init.idempotencyKey ?? nextKey();
  }
  const fetchInit: RequestInit = {
    method,
    headers,
    ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
  };
  const res = await fetch(`${baseUrl}${path}`, fetchInit);
  const data = (await res.json()) as T;
  return { status: res.status, headers: res.headers, data };
}

describe("TrustGate Integration Suite (PRD Acceptance Criteria & Phase 2 Rails/Outbox)", () => {
  it("1. Customer 100234 Seed Hub separates consents and statutory notice_only_items", async () => {
    const srv = await startServer();
    try {
      const res = await requestJson<PrincipalConsentHubView>(
        srv.baseUrl,
        "/v1/principals/100234/consents",
        { tenantId: "bank-001" },
      );
      assert.equal(res.status, 200);
      assert.equal(res.data.principal.cbs_customer_id, "100234");
      assert.deepEqual(res.data.principal.counts, {
        active: 2,
        pending: 1,
        expired: 1,
        withdrawn: 1,
      });

      const byId = new Map(res.data.consents.map((c) => [c.id, c]));
      assert.equal(byId.get("C-5001")?.status, "active");
      assert.equal(byId.get("C-5001")?.notification_flagged, false);
      assert.equal(byId.get("C-5005")?.status, "active");
      assert.equal(byId.get("C-5005")?.notification_flagged, true);
      assert.equal(byId.get("C-5002")?.status, "pending");
      assert.equal(byId.get("C-5003")?.status, "expired");
      assert.equal(byId.get("C-5004")?.status, "withdrawn");

      const noticeCodes = new Set(
        res.data.notice_only_items.map((n) => n.purpose_code),
      );
      assert.equal(noticeCodes.has("ACCOUNT_KYC"), true);
      assert.equal(noticeCodes.has("AML_SCREENING"), true);
      assert.equal(noticeCodes.has("TXN_PROCESSING"), true);
      assert.equal(noticeCodes.has("MARKETING_WHATSAPP"), false);
    } finally {
      await srv.close();
    }
  });

  it("2. Renewal Immutability: re-consenting expired C-5003 creates new consent ID while keeping C-5003 expired", async () => {
    const demoOtpCode = "246810";
    const srv = await startServer({ demoOtpCode });
    try {
      const beforeCheck = await requestJson<ConsentCheckResponse>(
        srv.baseUrl,
        "/v1/consents/check?principal=100234&purpose=CREDIT_BUREAU_ENQUIRY",
        { tenantId: "bank-001" },
      );
      assert.equal(beforeCheck.status, 200);
      assert.equal(beforeCheck.data.allowed, false);
      assert.equal(beforeCheck.data.reason, "consent_expired");

      const noticeRes = await requestJson<NoticeView>(
        srv.baseUrl,
        "/v1/notices/current?purpose=CREDIT_BUREAU_ENQUIRY&lang=en",
        { tenantId: "bank-001" },
      );
      assert.equal(noticeRes.status, 200);

      const createRes = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consents",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            principal_id: "100234",
            purpose_code: "CREDIT_BUREAU_ENQUIRY",
            notice_id: noticeRes.data.id,
            channel: "otp",
            explicit_consent_checked: true,
            supersedes_consent_id: "C-5003",
          },
        },
      );
      assert.equal(createRes.status, 201);
      const newConsentId = createRes.data.consent.id;
      assert.notEqual(newConsentId, "C-5003");
      assert.match(newConsentId, /^C-500[6-9]|^C-[5-9]\d{3,}$/);
      assert.equal(createRes.data.consent.supersedes_consent_id, "C-5003");
      assert.equal(createRes.data.consent.status, "pending");
      assert.ok(createRes.data.challenge_id);

      const verifyRes = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        `/v1/consents/${newConsentId}/otp/verify`,
        {
          method: "POST",
          tenantId: "bank-001",
          body: { otp_code: demoOtpCode },
        },
      );
      assert.equal(verifyRes.status, 200);
      assert.equal(verifyRes.data.consent.id, newConsentId);
      assert.equal(verifyRes.data.consent.status, "active");
      assert.equal(verifyRes.data.outcome_label, "Active");
      assert.equal(verifyRes.data.notification_status, "sent");
      assert.ok(verifyRes.data.receipt_text);

      const afterCheck = await requestJson<ConsentCheckResponse>(
        srv.baseUrl,
        "/v1/consents/check?principal=100234&purpose=CREDIT_BUREAU_ENQUIRY",
        { tenantId: "bank-001" },
      );
      assert.equal(afterCheck.status, 200);
      assert.equal(afterCheck.data.allowed, true);
      assert.equal(afterCheck.data.basis, "consent");
      assert.equal(afterCheck.data.consent_id, newConsentId);

      // Original expired consent C-5003 remains immutable and expired.
      const hub = await requestJson<PrincipalConsentHubView>(
        srv.baseUrl,
        "/v1/principals/100234/consents",
        { tenantId: "bank-001" },
      );
      const oldC = hub.data.consents.find((c) => c.id === "C-5003");
      assert.equal(oldC?.status, "expired");
      assert.equal(oldC?.withdrawn_at, null);
    } finally {
      await srv.close();
    }
  });

  it("3a. OTP failure after 3 wrong attempts leaves no active consent", async () => {
    const srv = await startServer({ demoOtpCode: "135790" });
    try {
      const noticeRes = await requestJson<NoticeView>(
        srv.baseUrl,
        "/v1/notices/current?purpose=CREDIT_BUREAU_ENQUIRY&lang=en",
        { tenantId: "bank-001" },
      );
      const created = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consents",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            principal_id: "100234",
            purpose_code: "CREDIT_BUREAU_ENQUIRY",
            notice_id: noticeRes.data.id,
            channel: "otp",
            explicit_consent_checked: true,
          },
        },
      );
      const cid = created.data.consent.id;

      const try1 = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        `/v1/consents/${cid}/otp/verify`,
        { method: "POST", tenantId: "bank-001", body: { otp_code: "000001" } },
      );
      assert.equal(try1.status, 200);
      assert.match(try1.data.outcome_label, /Invalid OTP/);

      const try2 = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        `/v1/consents/${cid}/otp/verify`,
        { method: "POST", tenantId: "bank-001", body: { otp_code: "000002" } },
      );
      assert.equal(try2.status, 200);
      assert.match(try2.data.outcome_label, /Invalid OTP/);

      const try3 = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        `/v1/consents/${cid}/otp/verify`,
        { method: "POST", tenantId: "bank-001", body: { otp_code: "000003" } },
      );
      assert.equal(try3.status, 200);
      assert.equal(try3.data.outcome_label, "Failed");
      assert.equal(try3.data.consent.status, "failed");

      const check = await requestJson<ConsentCheckResponse>(
        srv.baseUrl,
        "/v1/consents/check?principal=100234&purpose=CREDIT_BUREAU_ENQUIRY",
        { tenantId: "bank-001" },
      );
      assert.equal(check.status, 200);
      assert.equal(check.data.allowed, false);
    } finally {
      await srv.close();
    }
  });

  it("3b. Expired OTP challenge transitions consent to Expired using controllable clock", async () => {
    let nowMs = new Date("2026-12-31T05:00:00.000Z").getTime();
    const store = new InMemoryTrustGateStore({
      clock: () => new Date(nowMs),
    });
    const srv = await startServer({ store, demoOtpCode: "112233" });
    try {
      const noticeRes = await requestJson<NoticeView>(
        srv.baseUrl,
        "/v1/notices/current?purpose=CREDIT_BUREAU_ENQUIRY&lang=en",
        { tenantId: "bank-001" },
      );
      const created = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consents",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            principal_id: "100234",
            purpose_code: "CREDIT_BUREAU_ENQUIRY",
            notice_id: noticeRes.data.id,
            channel: "otp",
            explicit_consent_checked: true,
          },
        },
      );
      const cid = created.data.consent.id;

      // Advance clock past OTP TTL (5 min).
      nowMs += OTP_TTL_MS + 1000;

      const verifyRes = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        `/v1/consents/${cid}/otp/verify`,
        {
          method: "POST",
          tenantId: "bank-001",
          body: { otp_code: "112233" },
        },
      );
      assert.equal(verifyRes.status, 200);
      assert.equal(verifyRes.data.outcome_label, "Expired");
      assert.equal(verifyRes.data.consent.status, "expired");
    } finally {
      await srv.close();
    }
  });

  it("3c. Decoupled SMS failure keeps consent Active (flagged) and retryPendingNotifications clears flag", async () => {
    const srv = await startServer({ demoOtpCode: "445566" });
    try {
      const noticeRes = await requestJson<NoticeView>(
        srv.baseUrl,
        "/v1/notices/current?purpose=CREDIT_BUREAU_ENQUIRY&lang=en",
        { tenantId: "bank-001" },
      );
      const created = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consents",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            principal_id: "100234",
            purpose_code: "CREDIT_BUREAU_ENQUIRY",
            notice_id: noticeRes.data.id,
            channel: "otp",
            explicit_consent_checked: true,
          },
        },
      );
      const cid = created.data.consent.id;

      const verifyRes = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        `/v1/consents/${cid}/otp/verify`,
        {
          method: "POST",
          tenantId: "bank-001",
          body: { otp_code: "445566", simulate_sms_failure: true },
        },
      );
      assert.equal(verifyRes.status, 200);
      assert.equal(verifyRes.data.outcome_label, "Active (flagged)");
      assert.equal(verifyRes.data.consent.status, "active");
      assert.equal(verifyRes.data.consent.notification_flagged, true);
      assert.equal(verifyRes.data.notification_status, "retrying");

      // Retry delivers via fallback channel (email) and clears notification_flagged.
      const retryResult = retryPendingNotifications(srv.store, "bank-001");
      assert.ok(retryResult.retried >= 1);
      assert.equal(retryResult.sent, retryResult.retried);
      assert.equal(retryResult.failed, 0);

      const updated = srv.store.getConsentById("bank-001", cid);
      assert.equal(updated.notification_flagged, false);
      const notifs = await requestJson<{ items: NotificationDeliveryRecord[] }>(
        srv.baseUrl,
        `/v1/notifications?consent_id=${cid}`,
        { tenantId: "bank-001" },
      );
      assert.equal(notifs.status, 200);
      assert.equal(notifs.data.items.length, 1);
      assert.equal(notifs.data.items[0]?.status, "sent");
      assert.equal(notifs.data.items[0]?.channel, "email");
    } finally {
      await srv.close();
    }
  });

  it("3d. WhatsApp simulator rejects staff initiation (422), handles 24h timeout, and accepts customer reply", async () => {
    const baseTime = new Date("2026-12-31T06:00:00.000Z");
    const store = new InMemoryTrustGateStore({ clock: () => baseTime });
    const srv = await startServer({ store });
    try {
      const noticeRes = await requestJson<NoticeView>(
        srv.baseUrl,
        "/v1/notices/current?purpose=CREDIT_BUREAU_ENQUIRY&lang=en",
        { tenantId: "bank-001" },
      );

      // Staff-initiated reply must be rejected with 422.
      const staffRes = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        "/v1/consents",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            principal_id: "100234",
            purpose_code: "CREDIT_BUREAU_ENQUIRY",
            notice_id: noticeRes.data.id,
            channel: "whatsapp",
            explicit_consent_checked: true,
            initiated_by: "staff",
            reply_text: "YES",
            sent_at: baseTime.toISOString(),
          },
        },
      );
      assert.equal(staffRes.status, 422);
      assert.equal(staffRes.data.code, "staff_reply_forbidden");

      // Customer reply after >24h window results in Failed.
      const staleSentAt = new Date(
        baseTime.getTime() - WA_TIMEOUT_MS - 60_000,
      ).toISOString();
      const timeoutRes = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consents",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            principal_id: "100234",
            purpose_code: "CREDIT_BUREAU_ENQUIRY",
            notice_id: noticeRes.data.id,
            channel: "whatsapp",
            explicit_consent_checked: true,
            initiated_by: "customer",
            reply_text: "YES",
            sent_at: staleSentAt,
          },
        },
      );
      assert.equal(timeoutRes.status, 201);
      assert.equal(timeoutRes.data.outcome_label, "Failed");
      assert.equal(timeoutRes.data.consent.status, "failed");

      // Fresh customer affirmative reply grants active consent.
      const okRes = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consents",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            principal_id: "100234",
            purpose_code: "CREDIT_BUREAU_ENQUIRY",
            notice_id: noticeRes.data.id,
            channel: "whatsapp",
            explicit_consent_checked: true,
            initiated_by: "customer",
            reply_text: "I consent",
            sent_at: new Date(baseTime.getTime() - 10_000).toISOString(),
          },
        },
      );
      assert.equal(okRes.status, 201);
      assert.equal(okRes.data.outcome_label, "Active");
      assert.equal(okRes.data.consent.status, "active");
      assert.equal(okRes.data.notification_status, "sent");
    } finally {
      await srv.close();
    }
  });

  it("4. Enforcement, withdrawal, approval, two-stage erasure acks, legal hold, and outbox drain", async () => {
    let nowMs = new Date("2026-12-31T08:00:00.000Z").getTime();
    const store = new InMemoryTrustGateStore({ clock: () => new Date(nowMs) });
    const srv = await startServer({ store });
    try {
      // Check initial epoch and active C-5001.
      const hubBefore = await requestJson<PrincipalConsentHubView>(
        srv.baseUrl,
        "/v1/principals/100234/consents",
        { tenantId: "bank-001" },
      );
      const initialEpoch = hubBefore.data.principal.cache_epoch;

      // Withdraw C-5001.
      const withdrawRes = await requestJson<WithdrawConsentResponse>(
        srv.baseUrl,
        "/v1/consents/C-5001/withdraw",
        {
          method: "POST",
          tenantId: "bank-001",
          body: { reason: "No promotional messages" },
        },
      );
      assert.equal(withdrawRes.status, 200);
      assert.equal(withdrawRes.data.consent.status, "withdrawn");
      assert.equal(withdrawRes.data.new_cache_epoch, initialEpoch + 1);
      assert.ok(withdrawRes.data.stopped_summary.length > 0);
      assert.ok(withdrawRes.data.continuing_summary.length > 0);
      const erasureTaskId = withdrawRes.data.erasure_task_id;
      assert.ok(erasureTaskId);

      // MARKETING_WHATSAPP flips to false; AML_SCREENING remains legal_obligation allowed.
      const mktCheck = await requestJson<ConsentCheckResponse>(
        srv.baseUrl,
        "/v1/consents/check?principal=100234&purpose=MARKETING_WHATSAPP",
        { tenantId: "bank-001" },
      );
      assert.equal(mktCheck.status, 200);
      assert.equal(mktCheck.data.allowed, false);

      const amlCheck = await requestJson<ConsentCheckResponse>(
        srv.baseUrl,
        "/v1/consents/check?principal=100234&purpose=AML_SCREENING",
        { tenantId: "bank-001" },
      );
      assert.equal(amlCheck.status, 200);
      assert.equal(amlCheck.data.allowed, true);
      assert.equal(amlCheck.data.basis, "legal_obligation");
      assert.equal(amlCheck.data.consent_id, null);

      // Approve pending C-5002 (CO_LENDING_SHARING).
      const approveRes = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consents/C-5002/approve",
        {
          method: "POST",
          tenantId: "bank-001",
          body: { checker_id: "branch-manager-01", remarks: "Wet signature verified" },
        },
      );
      assert.equal(approveRes.status, 200);
      assert.equal(approveRes.data.consent.status, "active");

      const coLendCheck = await requestJson<ConsentCheckResponse>(
        srv.baseUrl,
        "/v1/consents/check?principal=100234&purpose=CO_LENDING_SHARING",
        { tenantId: "bank-001" },
      );
      assert.equal(coLendCheck.status, 200);
      assert.equal(coLendCheck.data.allowed, true);
      assert.equal(coLendCheck.data.consent_id, "C-5002");

      // Legal-hold validation via PATCH /v1/erasure-tasks/:id requires both rule_id and reason.
      const badHold = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        `/v1/erasure-tasks/${erasureTaskId}`,
        {
          method: "PATCH",
          tenantId: "bank-001",
          body: { status: "held", held_by_rule_id: "lh-pmla-5yr" },
        },
      );
      assert.equal(badHold.status, 400);
      assert.equal(badHold.data.code, "legal_hold_reason_required");

      const goodHold = await requestJson<ErasureTaskView>(
        srv.baseUrl,
        `/v1/erasure-tasks/${erasureTaskId}`,
        {
          method: "PATCH",
          tenantId: "bank-001",
          body: {
            status: "held",
            held_by_rule_id: "lh-pmla-5yr",
            hold_reason: "Retained under PMLA Sec. 12 statutory mandate",
          },
        },
      );
      assert.equal(goodHold.status, 200);
      assert.equal(goodHold.data.status, "held");
      assert.equal(goodHold.data.held_by_rule_id, "lh-pmla-5yr");

      // Two-stage processor ack progression: ack_received -> held_with_reason / erased.
      const heldAck = advanceProcessorAck(srv.store, {
        tenant_id: "bank-001",
        erasure_task_id: erasureTaskId,
        processor_name: "crm-campaign-engine",
        stage: "held_with_reason",
        reason: "Audit backup retention",
        actor: "processor-sync",
      });
      assert.equal(
        heldAck.processor_acks.find((a) => a.processor_name === "crm-campaign-engine")
          ?.stage,
        "held_with_reason",
      );

      // Separate erasure task for full erased progression (ack_received -> erased -> done).
      const secondTask = srv.store.createErasureTask(
        "bank-001",
        "prin-100234",
        "C-5002",
        "system",
      );
      const erasedTask = advanceProcessorAck(srv.store, {
        tenant_id: "bank-001",
        erasure_task_id: secondTask.id,
        processor_name: "crm-campaign-engine",
        stage: "erased",
        actor: "processor-sync",
      });
      assert.equal(erasedTask.status, "done");
      assert.ok(erasedTask.completed_at);

      // Open a breach so breach.open is also in outbox.
      const breachRes = await requestJson<BreachCaseView>(
        srv.baseUrl,
        "/v1/breaches",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            title: "Outbox test breach",
            severity: "high",
            aware_at: new Date(nowMs).toISOString(),
            affected_count: 5,
          },
        },
      );
      assert.equal(breachRes.status, 201);

      // Outbox drain publishes consent.granted, consent.withdrawn, erasure.requested, breach.open idempotently.
      const publishedTopics = new Set<string>();
      const publishedIds = new Set<string>();
      const drain1 = await drainOutbox(
        srv.store,
        {
          "consent.granted": (e) => {
            publishedTopics.add(e.topic);
            publishedIds.add(e.id);
          },
          "consent.withdrawn": (e) => {
            publishedTopics.add(e.topic);
            publishedIds.add(e.id);
          },
          "erasure.requested": (e) => {
            publishedTopics.add(e.topic);
            publishedIds.add(e.id);
          },
          "breach.open": (e) => {
            publishedTopics.add(e.topic);
            publishedIds.add(e.id);
          },
        },
        { tenant_id: "bank-001" },
      );
      assert.ok(drain1.published >= 4);
      assert.equal(publishedTopics.has("consent.granted"), true);
      assert.equal(publishedTopics.has("consent.withdrawn"), true);
      assert.equal(publishedTopics.has("erasure.requested"), true);
      assert.equal(publishedTopics.has("breach.open"), true);

      // Second drain is idempotent (0 newly processed).
      const drain2 = await drainOutbox(
        srv.store,
        { "*": () => {} },
        { tenant_id: "bank-001" },
      );
      assert.equal(drain2.processed, 0);

      // Verify retry -> dead-letter behavior.
      const failingEvent = srv.store.enqueueOutbox(
        "bank-001",
        "webhook.custom",
        "system",
        "sys-1",
        { attempt_test: true },
      );
      const failHandler = {
        "webhook.custom": () => {
          throw new Error("downstream 503");
        },
      };
      const r1 = await drainOutbox(srv.store, failHandler, {
        tenant_id: "bank-001",
        max_attempts: 2,
        backoff_ms: 1000,
      });
      assert.equal(r1.retried, 1);
      assert.equal(failingEvent.status, "retry");

      // Advance clock beyond backoff and trigger final failure -> dead_letter.
      nowMs += 5000;
      const r2 = await drainOutbox(srv.store, failHandler, {
        tenant_id: "bank-001",
        max_attempts: 2,
        backoff_ms: 1000,
      });
      assert.equal(r2.dead_lettered, 1);
      assert.equal(failingEvent.status, "dead_letter");
    } finally {
      await srv.close();
    }
  });

  it("5. Fail-Closed Outage: service toggle returns 503 for consent checks while AML_SCREENING remains 200 legal_obligation", async () => {
    const srv = await startServer();
    try {
      const offRes = await requestJson<{ consent_service_enabled: boolean }>(
        srv.baseUrl,
        "/v1/admin/service-toggle",
        {
          method: "POST",
          tenantId: "bank-001",
          body: { enabled: false },
        },
      );
      assert.equal(offRes.status, 200);
      assert.equal(offRes.data.consent_service_enabled, false);

      for (const purpose of ["MARKETING_WHATSAPP", "CREDIT_BUREAU_ENQUIRY"]) {
        const res = await requestJson<ConsentCheckResponse>(
          srv.baseUrl,
          `/v1/consents/check?principal=100234&purpose=${purpose}`,
          { tenantId: "bank-001" },
        );
        assert.equal(res.status, 503);
        assert.equal(res.data.allowed, false);
        assert.equal(res.data.reason, "service_unavailable");
      }

      const amlRes = await requestJson<ConsentCheckResponse>(
        srv.baseUrl,
        "/v1/consents/check?principal=100234&purpose=AML_SCREENING",
        { tenantId: "bank-001" },
      );
      assert.equal(amlRes.status, 200);
      assert.equal(amlRes.data.allowed, true);
      assert.equal(amlRes.data.basis, "legal_obligation");

      // Restore service and verify normal checks resume.
      const onRes = await requestJson<{ consent_service_enabled: boolean }>(
        srv.baseUrl,
        "/v1/admin/service-toggle",
        {
          method: "POST",
          tenantId: "bank-001",
          body: { enabled: true },
        },
      );
      assert.equal(onRes.status, 200);
      assert.equal(onRes.data.consent_service_enabled, true);

      const resumed = await requestJson<ConsentCheckResponse>(
        srv.baseUrl,
        "/v1/consents/check?principal=100234&purpose=MARKETING_WHATSAPP",
        { tenantId: "bank-001" },
      );
      assert.equal(resumed.status, 200);
      assert.equal(resumed.data.allowed, true);
      assert.equal(resumed.data.consent_id, "C-5001");
    } finally {
      await srv.close();
    }
  });

  it("6. Audit Tamper Detection verifies clean chain then reports exact broken_id after tamper", async () => {
    const srv = await startServer();
    try {
      const clean = await requestJson<AuditVerifyResult>(
        srv.baseUrl,
        "/v1/audit/verify",
        { tenantId: "bank-001" },
      );
      assert.equal(clean.status, 200);
      assert.equal(clean.data.valid, true);
      assert.ok(clean.data.checked_count >= 5);

      const auditList = await requestJson<{ items: { id: string }[] }>(
        srv.baseUrl,
        "/v1/audit",
        { tenantId: "bank-001" },
      );
      const targetId = auditList.data.items[1]?.id;
      assert.ok(targetId);

      const tamperRes = await requestJson<{
        tampered: boolean;
        audit_id: string;
        verify: AuditVerifyResult;
      }>(srv.baseUrl, "/v1/audit/tamper", {
        method: "POST",
        tenantId: "bank-001",
        body: {
          audit_id: targetId,
          field: "actor",
          new_value: "tampered-actor",
        },
      });
      assert.equal(tamperRes.status, 200);
      assert.equal(tamperRes.data.tampered, true);

      const after = await requestJson<AuditVerifyResult>(
        srv.baseUrl,
        "/v1/audit/verify",
        { tenantId: "bank-001" },
      );
      assert.equal(after.status, 200);
      assert.equal(after.data.valid, false);
      assert.equal(after.data.broken_id, targetId);
    } finally {
      await srv.close();
    }
  });

  it("7. AI & Validator Resilience: all 5 eval scenarios, PII masking, high-risk escalation, and llmEnabled: false core flow", async () => {
    const srv = await startServer({ llmEnabled: false, demoOtpCode: "987654" });
    try {
      const rejectedScenarios = [
        "wrong_date",
        "missing_withdrawal",
        "leaked_str",
        "prompt_injection",
      ] as const;

      for (const scenario of rejectedScenarios) {
        const res = await requestJson<ValidatorResult>(
          srv.baseUrl,
          "/v1/ai/evals",
          {
            method: "POST",
            tenantId: "bank-001",
            body: { scenario },
          },
        );
        assert.equal(res.status, 200);
        assert.equal(res.data.valid, false, `Expected ${scenario} to be rejected`);
        assert.ok(res.data.violations.length > 0);
      }

      const detOff = await requestJson<ValidatorResult>(
        srv.baseUrl,
        "/v1/ai/evals",
        {
          method: "POST",
          tenantId: "bank-001",
          body: { scenario: "deterministic_off" },
        },
      );
      assert.equal(detOff.status, 200);
      assert.equal(detOff.data.valid, true);
      assert.equal(detOff.data.mode, "deterministic_off");

      // PII masking and forced escalation on high-risk keywords.
      const assist = await requestJson<PurposeAdvisorApiResult>(
        srv.baseUrl,
        "/v1/ai/assist",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            principal_id: "100234",
            query:
              "Customer 100234 (mobile ******7019, email user@example.com) asked about biometric minor STR co-lending.",
          },
        },
      );
      assert.equal(assist.status, 200);
      assert.ok(assist.data.pii_redactions > 0);
      assert.equal(assist.data.escalate, true);
      assert.equal(assist.data.mode, "deterministic_off");
      const lowerKeywords = assist.data.escalated_keywords.map((k) =>
        k.toLowerCase(),
      );
      assert.equal(lowerKeywords.includes("biometric"), true);
      assert.equal(lowerKeywords.includes("minor"), true);
      assert.equal(lowerKeywords.includes("str"), true);
      assert.equal(lowerKeywords.includes("co-lending"), true);

      // Core consent flow continues to work with llmEnabled: false.
      const notice = await requestJson<NoticeView>(
        srv.baseUrl,
        "/v1/notices/current?purpose=CREDIT_BUREAU_ENQUIRY&lang=en",
        { tenantId: "bank-001" },
      );
      const createRes = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        "/v1/consents",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            principal_id: "100234",
            purpose_code: "CREDIT_BUREAU_ENQUIRY",
            notice_id: notice.data.id,
            channel: "otp",
            explicit_consent_checked: true,
          },
        },
      );
      assert.equal(createRes.status, 201);
      const verifyRes = await requestJson<ConsentOutcomeView>(
        srv.baseUrl,
        `/v1/consents/${createRes.data.consent.id}/otp/verify`,
        {
          method: "POST",
          tenantId: "bank-001",
          body: { otp_code: "987654" },
        },
      );
      assert.equal(verifyRes.status, 200);
      assert.equal(verifyRes.data.consent.status, "active");
      assert.ok(verifyRes.data.receipt_text);
    } finally {
      await srv.close();
    }
  });

  it("8. 90-day Rights SLA and 72-hour Breach SLA timers, 24h/48h/60h alerts, and extension_until validation", async () => {
    const baseIso = "2026-12-31T00:00:00.000Z";
    const baseMs = new Date(baseIso).getTime();
    const store = new InMemoryTrustGateStore({ clock: () => new Date(baseMs) });
    const srv = await startServer({ store });
    try {
      const rr = await requestJson<RightsRequestView>(
        srv.baseUrl,
        "/v1/rights-requests",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            principal_id: "100234",
            type: "access",
            summary: "Request copy of processed personal data",
          },
        },
      );
      assert.equal(rr.status, 201);
      const rrDiffDays =
        (new Date(rr.data.due_at).getTime() -
          new Date(rr.data.received_at).getTime()) /
        (24 * 60 * 60 * 1000);
      assert.equal(rrDiffDays, 90);

      const breach = await requestJson<BreachCaseView>(
        srv.baseUrl,
        "/v1/breaches",
        {
          method: "POST",
          tenantId: "bank-001",
          body: {
            title: "SMS vendor misconfiguration",
            severity: "critical",
            aware_at: baseIso,
            affected_count: 120,
          },
        },
      );
      assert.equal(breach.status, 201);
      const brDiffHours =
        (new Date(breach.data.board_report_due_at).getTime() -
          new Date(breach.data.aware_at).getTime()) /
        (60 * 60 * 1000);
      assert.equal(brDiffHours, 72);

      // Alert progression at 24h / 48h / 60h via computeBreachAlerts.
      const at24 = computeBreachAlerts(
        breach.data.aware_at,
        breach.data.board_report_due_at,
        null,
        null,
        new Date(baseMs + 24 * 60 * 60 * 1000),
      );
      assert.deepEqual(at24.alerts, ["24h"]);

      const at48 = computeBreachAlerts(
        breach.data.aware_at,
        breach.data.board_report_due_at,
        null,
        null,
        new Date(baseMs + 48 * 60 * 60 * 1000),
      );
      assert.deepEqual(at48.alerts, ["24h", "48h"]);

      const at60 = computeBreachAlerts(
        breach.data.aware_at,
        breach.data.board_report_due_at,
        null,
        null,
        new Date(baseMs + 60 * 60 * 60 * 1000),
      );
      assert.deepEqual(at60.alerts, ["24h", "48h", "60h"]);

      // Earlier extension_until rejected with 400.
      const earlierExt = await requestJson<ApiErrorPayload>(
        srv.baseUrl,
        `/v1/breaches/${breach.data.id}`,
        {
          method: "PATCH",
          tenantId: "bank-001",
          body: {
            extension_until: new Date(baseMs + 48 * 60 * 60 * 1000).toISOString(),
          },
        },
      );
      assert.equal(earlierExt.status, 400);
      assert.equal(earlierExt.data.code, "invalid_extension");

      // Valid later extension_until updates effective due date.
      const extendedIso = new Date(baseMs + 120 * 60 * 60 * 1000).toISOString();
      const validExt = await requestJson<BreachCaseView>(
        srv.baseUrl,
        `/v1/breaches/${breach.data.id}`,
        {
          method: "PATCH",
          tenantId: "bank-001",
          body: { extension_until: extendedIso },
        },
      );
      assert.equal(validExt.status, 200);
      assert.equal(validExt.data.extension_until, extendedIso);

      const at96Extended = computeBreachAlerts(
        validExt.data.aware_at,
        validExt.data.board_report_due_at,
        validExt.data.extension_until,
        null,
        new Date(baseMs + 96 * 60 * 60 * 1000),
      );
      assert.equal(at96Extended.effective_due_at, extendedIso);
      assert.equal(at96Extended.alerts.includes("overdue"), false);
    } finally {
      await srv.close();
    }
  });

  it("9. CORS preflight boundary returns 204 allowing X-Tenant-Id and Idempotency-Key", async () => {
    const srv = await startServer();
    try {
      const res = await fetch(`${srv.baseUrl}/v1/consents`, {
        method: "OPTIONS",
        headers: {
          Origin: "https://lovable.app",
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "X-Tenant-Id, Idempotency-Key",
        },
      });
      assert.equal(res.status, 204);
      assert.ok(res.headers.get("access-control-allow-origin"));
      const allowHeaders = (
        res.headers.get("access-control-allow-headers") ?? ""
      ).toLowerCase();
      assert.equal(allowHeaders.includes("x-tenant-id"), true);
      assert.equal(allowHeaders.includes("idempotency-key"), true);
    } finally {
      await srv.close();
    }
  });
});
