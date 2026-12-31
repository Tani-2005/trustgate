import { createHmac, randomInt, timingSafeEqual } from "node:crypto";
import {
  TrustGateError,
  sha256Hex,
  type InMemoryTrustGateStore,
} from "./store.ts";
import type {
  ConsentOutcomeView,
  NotificationDeliveryRecord,
  OtpChallengeRecord,
} from "./types.ts";

export const OTP_TTL_MS = 5 * 60 * 1000;
export const OTP_MAX_ATTEMPTS = 3;
export const WA_TIMEOUT_MS = 24 * 60 * 60 * 1000;
export const CM_MAX_SKEW_MS = 5 * 60 * 1000;

const AFFIRMATIVE_WA_REPLIES = new Set([
  "yes",
  "i consent",
  "agree",
  "confirm",
]);

function constantTimeHexEqual(leftHex: string, rightHex: string): boolean {
  const leftNormalized = leftHex.trim().toLowerCase();
  const rightNormalized = rightHex.trim().toLowerCase();
  if (
    leftNormalized.length !== rightNormalized.length ||
    leftNormalized.length % 2 !== 0 ||
    !/^[0-9a-f]+$/.test(leftNormalized) ||
    !/^[0-9a-f]+$/.test(rightNormalized)
  ) {
    return false;
  }
  const leftBuf = Buffer.from(leftNormalized, "hex");
  const rightBuf = Buffer.from(rightNormalized, "hex");
  if (leftBuf.length !== rightBuf.length) {
    return false;
  }
  return timingSafeEqual(leftBuf, rightBuf);
}

function nextFallbackChannel(
  current: NotificationDeliveryRecord["channel"],
): NotificationDeliveryRecord["channel"] {
  if (current === "sms") return "email";
  if (current === "email") return "whatsapp";
  return current;
}

export function createOtpChallenge(
  store: InMemoryTrustGateStore,
  params: {
    tenant_id: string;
    consent_id: string;
    principal_id: string;
    purpose_id: string;
    notice_id: string;
    channel: "otp" | "print_guardian_otp";
    code?: string;
  },
): { challenge: OtpChallengeRecord; dev_otp_code: string } {
  store.getTenant(params.tenant_id);

  let code: string;
  if (params.code !== undefined) {
    if (!/^\d{6}$/.test(params.code)) {
      throw new TrustGateError(
        400,
        "invalid_otp_format",
        "OTP code must be exactly 6 digits.",
      );
    }
    code = params.code;
  } else {
    code = String(randomInt(100000, 1000000));
  }

  const nowDate = store.now();
  const createdAt = nowDate.toISOString();
  const expiresAt = new Date(nowDate.getTime() + OTP_TTL_MS).toISOString();

  const challenge: OtpChallengeRecord = {
    id: store.newRecordId("otp"),
    tenant_id: params.tenant_id,
    consent_id: params.consent_id,
    principal_id: params.principal_id,
    purpose_id: params.purpose_id,
    notice_id: params.notice_id,
    channel: params.channel,
    code_hash: sha256Hex(code),
    attempts: 0,
    max_attempts: OTP_MAX_ATTEMPTS,
    expires_at: expiresAt,
    status: "pending",
    created_at: createdAt,
  };

  store.saveOtpChallenge(challenge);
  store.appendAuditInternal(
    params.tenant_id,
    "otp-rail",
    "otp.challenge_created",
    "otp_challenge",
    challenge.id,
    {
      consent_id: params.consent_id,
      channel: params.channel,
      expires_at: expiresAt,
    },
  );

  return { challenge, dev_otp_code: code };
}

export function verifyOtpChallenge(
  store: InMemoryTrustGateStore,
  params: {
    tenant_id: string;
    id_or_consent_id: string;
    otp_code: string;
    actor: string;
    receipt_text: string;
    simulate_sms_failure?: boolean;
  },
): ConsentOutcomeView {
  const challenge = store.findOtpChallengeByIdOrConsent(
    params.tenant_id,
    params.id_or_consent_id,
  );
  if (!challenge) {
    throw new TrustGateError(
      404,
      "otp_challenge_not_found",
      `OTP challenge "${params.id_or_consent_id}" not found.`,
    );
  }

  const consent = store.getConsentById(params.tenant_id, challenge.consent_id);

  if (challenge.status === "verified") {
    throw new TrustGateError(
      409,
      "otp_already_verified",
      "OTP challenge has already been verified.",
    );
  }

  if (challenge.status === "expired") {
    if (consent.status === "pending") {
      store.transitionConsentStatus(
        params.tenant_id,
        consent.id,
        "expired",
        params.actor,
        { reason: "otp_expired" },
      );
    }
    const currentConsent = store.getConsentById(params.tenant_id, consent.id);
    return {
      consent: store.toConsentView(currentConsent),
      outcome_label: "Expired",
      receipt_text: null,
      notification_status: "not_applicable",
      challenge_id: challenge.id,
    };
  }

  if (challenge.status === "failed") {
    if (consent.status === "pending") {
      store.transitionConsentStatus(
        params.tenant_id,
        consent.id,
        "failed",
        params.actor,
        { reason: "otp_attempts_exceeded" },
      );
    }
    throw new TrustGateError(
      422,
      "otp_attempts_exceeded",
      "OTP challenge has failed after reaching maximum attempts.",
    );
  }

  const nowMs = store.now().getTime();
  const expiresMs = new Date(challenge.expires_at).getTime();
  if (nowMs > expiresMs) {
    challenge.status = "expired";
    store.saveOtpChallenge(challenge);
    if (consent.status === "pending") {
      store.transitionConsentStatus(
        params.tenant_id,
        consent.id,
        "expired",
        params.actor,
        { reason: "otp_expired" },
      );
    }
    const updatedConsent = store.getConsentById(params.tenant_id, consent.id);
    return {
      consent: store.toConsentView(updatedConsent),
      outcome_label: "Expired",
      receipt_text: null,
      notification_status: "not_applicable",
      challenge_id: challenge.id,
    };
  }

  if (challenge.attempts >= challenge.max_attempts) {
    challenge.status = "failed";
    store.saveOtpChallenge(challenge);
    if (consent.status === "pending") {
      store.transitionConsentStatus(
        params.tenant_id,
        consent.id,
        "failed",
        params.actor,
        { reason: "otp_attempts_exceeded" },
      );
    }
    throw new TrustGateError(
      422,
      "otp_attempts_exceeded",
      "Maximum OTP verification attempts exceeded.",
    );
  }

  const candidateHash = sha256Hex(params.otp_code.trim());
  const matched = constantTimeHexEqual(candidateHash, challenge.code_hash);

  if (!matched) {
    challenge.attempts += 1;
    if (challenge.attempts >= challenge.max_attempts) {
      challenge.status = "failed";
      store.saveOtpChallenge(challenge);
      if (consent.status === "pending") {
        store.transitionConsentStatus(
          params.tenant_id,
          consent.id,
          "failed",
          params.actor,
          { reason: "otp_attempts_exceeded" },
        );
      }
      const updatedConsent = store.getConsentById(params.tenant_id, consent.id);
      return {
        consent: store.toConsentView(updatedConsent),
        outcome_label: "Failed",
        receipt_text: null,
        notification_status: "not_applicable",
        challenge_id: challenge.id,
      };
    }

    store.saveOtpChallenge(challenge);
    const remaining = challenge.max_attempts - challenge.attempts;
    return {
      consent: store.toConsentView(consent),
      outcome_label: `Invalid OTP (${remaining} attempts left)`,
      receipt_text: null,
      notification_status: "not_applicable",
      challenge_id: challenge.id,
    };
  }

  challenge.status = "verified";
  store.saveOtpChallenge(challenge);

  const simulateFailure = Boolean(params.simulate_sms_failure);
  store.transitionConsentStatus(
    params.tenant_id,
    consent.id,
    "active",
    params.actor,
    {
      notification_flagged: simulateFailure,
      reason: "otp_verified",
    },
  );

  const delivery = dispatchNotification(store, {
    tenant_id: params.tenant_id,
    consent_id: consent.id,
    channel: "sms",
    receipt_text: params.receipt_text,
    simulate_failure: simulateFailure,
  });

  const activeConsent = store.getConsentById(params.tenant_id, consent.id);
  const notificationFailed = delivery.status === "retrying";

  return {
    consent: store.toConsentView(activeConsent),
    outcome_label: notificationFailed ? "Active (flagged)" : "Active",
    receipt_text: params.receipt_text,
    notification_status: notificationFailed ? "retrying" : "sent",
    challenge_id: challenge.id,
  };
}

export function processWhatsappReply(
  store: InMemoryTrustGateStore,
  params: {
    tenant_id: string;
    consent_id: string;
    initiated_by: "customer" | "staff";
    reply_text: string;
    sent_at: string;
    receipt_text: string;
    simulate_sms_failure?: boolean;
  },
): ConsentOutcomeView {
  if (params.initiated_by === "staff") {
    throw new TrustGateError(
      422,
      "staff_reply_forbidden",
      "WhatsApp consent must originate from the customer, never staff.",
    );
  }

  const consent = store.getConsentById(params.tenant_id, params.consent_id);
  const sentMs = new Date(params.sent_at).getTime();
  if (Number.isNaN(sentMs)) {
    throw new TrustGateError(
      400,
      "invalid_sent_at",
      "Invalid WhatsApp sent_at timestamp.",
    );
  }

  const nowMs = store.now().getTime();
  if (nowMs - sentMs > WA_TIMEOUT_MS) {
    if (consent.status === "pending") {
      store.transitionConsentStatus(
        params.tenant_id,
        consent.id,
        "failed",
        "whatsapp-rail",
        { reason: "whatsapp_reply_timeout" },
      );
    }
    const updatedConsent = store.getConsentById(params.tenant_id, consent.id);
    return {
      consent: store.toConsentView(updatedConsent),
      outcome_label: "Failed",
      receipt_text: null,
      notification_status: "not_applicable",
      challenge_id: null,
    };
  }

  const normalizedReply = params.reply_text.trim().toLowerCase();
  if (!AFFIRMATIVE_WA_REPLIES.has(normalizedReply)) {
    if (consent.status === "pending") {
      store.transitionConsentStatus(
        params.tenant_id,
        consent.id,
        "failed",
        "whatsapp-rail",
        { reason: "whatsapp_reply_not_affirmative" },
      );
    }
    const updatedConsent = store.getConsentById(params.tenant_id, consent.id);
    return {
      consent: store.toConsentView(updatedConsent),
      outcome_label: "Failed",
      receipt_text: null,
      notification_status: "not_applicable",
      challenge_id: null,
    };
  }

  const simulateFailure = Boolean(params.simulate_sms_failure);
  store.transitionConsentStatus(
    params.tenant_id,
    consent.id,
    "active",
    "customer:whatsapp",
    {
      notification_flagged: simulateFailure,
      reason: "whatsapp_customer_reply",
    },
  );

  const delivery = dispatchNotification(store, {
    tenant_id: params.tenant_id,
    consent_id: consent.id,
    channel: simulateFailure ? "sms" : "whatsapp",
    receipt_text: params.receipt_text,
    simulate_failure: simulateFailure,
  });

  const activeConsent = store.getConsentById(params.tenant_id, consent.id);
  const notificationFailed = delivery.status === "retrying";

  return {
    consent: store.toConsentView(activeConsent),
    outcome_label: notificationFailed ? "Active (flagged)" : "Active",
    receipt_text: params.receipt_text,
    notification_status: notificationFailed ? "retrying" : "sent",
    challenge_id: null,
  };
}

export function dispatchNotification(
  store: InMemoryTrustGateStore,
  params: {
    tenant_id: string;
    consent_id: string;
    channel: "sms" | "email" | "whatsapp" | "print";
    receipt_text: string;
    simulate_failure?: boolean;
  },
): NotificationDeliveryRecord {
  // Ensure consent exists in the caller's tenant scope.
  store.getConsentById(params.tenant_id, params.consent_id);
  const nowIso = store.nowIso();

  if (params.simulate_failure) {
    // Decoupled delivery: never roll back consent on notification failure.
    store.setConsentNotificationFlag(params.tenant_id, params.consent_id, true);
    const record: NotificationDeliveryRecord = {
      id: store.newRecordId("ntf"),
      tenant_id: params.tenant_id,
      consent_id: params.consent_id,
      channel: params.channel,
      status: "retrying",
      attempts: 1,
      last_error: `${params.channel.toUpperCase()} gateway unavailable (simulated failure); queued for fallback retry`,
      receipt_text: params.receipt_text,
      created_at: nowIso,
      updated_at: nowIso,
    };
    store.saveNotification(record);
    store.appendAuditInternal(
      params.tenant_id,
      "notification-rail",
      "notification.retrying",
      "notification",
      record.id,
      {
        consent_id: params.consent_id,
        channel: params.channel,
        attempts: 1,
      },
    );
    return record;
  }

  const record: NotificationDeliveryRecord = {
    id: store.newRecordId("ntf"),
    tenant_id: params.tenant_id,
    consent_id: params.consent_id,
    channel: params.channel,
    status: "sent",
    attempts: 1,
    last_error: null,
    receipt_text: params.receipt_text,
    created_at: nowIso,
    updated_at: nowIso,
  };
  store.saveNotification(record);
  store.appendAuditInternal(
    params.tenant_id,
    "notification-rail",
    "notification.sent",
    "notification",
    record.id,
    {
      consent_id: params.consent_id,
      channel: params.channel,
    },
  );
  return record;
}

export function retryPendingNotifications(
  store: InMemoryTrustGateStore,
  tenantId: string,
  options?: { simulate_still_down?: boolean },
): { retried: number; sent: number; failed: number } {
  const notifications = store.listNotifications(tenantId);
  const pending = notifications.filter(
    (n) => n.status === "retrying" || n.status === "queued",
  );

  let retried = 0;
  let sent = 0;
  let failed = 0;
  const simulateStillDown = Boolean(options?.simulate_still_down);

  for (const record of pending) {
    retried += 1;
    const fallbackChannel = nextFallbackChannel(record.channel);
    record.channel = fallbackChannel;
    record.attempts += 1;
    record.updated_at = store.nowIso();

    if (simulateStillDown) {
      record.status = "retrying";
      record.last_error = `${fallbackChannel.toUpperCase()} gateway still unavailable on retry attempt ${record.attempts}`;
      failed += 1;
      store.saveNotification(record);
      continue;
    }

    record.status = "sent";
    record.last_error = null;
    sent += 1;
    store.saveNotification(record);

    const remainingForConsent = store
      .listNotifications(tenantId, record.consent_id)
      .some((n) => n.status === "retrying" || n.status === "queued" || n.status === "failed");
    if (!remainingForConsent) {
      store.setConsentNotificationFlag(tenantId, record.consent_id, false);
    }

    store.appendAuditInternal(
      tenantId,
      "notification-rail",
      "notification.retry_sent",
      "notification",
      record.id,
      {
        consent_id: record.consent_id,
        channel: fallbackChannel,
        attempts: record.attempts,
      },
    );
  }

  return { retried, sent, failed };
}

export function signCmWebhookPayload(
  rawBody: string,
  timestampIso: string,
  nonce: string,
  secret: string,
): string {
  return createHmac("sha256", secret)
    .update(`${timestampIso}.${nonce}.${rawBody}`, "utf8")
    .digest("hex");
}

export function verifyCmWebhookSignatureAndTimestamp(params: {
  raw_body: string;
  signature: string;
  timestamp: string;
  nonce: string;
  secret: string;
  now_ms?: number;
}): void {
  if (!params.timestamp.trim()) {
    throw new TrustGateError(
      401,
      "cm_timestamp_invalid",
      "Consent Manager webhook timestamp is required.",
    );
  }

  const tsMs = new Date(params.timestamp).getTime();
  if (Number.isNaN(tsMs)) {
    throw new TrustGateError(
      401,
      "cm_timestamp_invalid",
      "Consent Manager webhook timestamp is invalid.",
    );
  }

  const nowMs = params.now_ms ?? Date.now();
  const skewMs = Math.abs(nowMs - tsMs);
  if (skewMs > CM_MAX_SKEW_MS) {
    throw new TrustGateError(
      401,
      "cm_timestamp_invalid",
      "Consent Manager webhook timestamp exceeds allowed 5-minute skew window.",
    );
  }

  const expectedSignature = signCmWebhookPayload(
    params.raw_body,
    params.timestamp,
    params.nonce,
    params.secret,
  );
  if (!constantTimeHexEqual(params.signature, expectedSignature)) {
    throw new TrustGateError(
      401,
      "cm_signature_invalid",
      "Consent Manager webhook HMAC-SHA256 signature verification failed.",
    );
  }
}

export function verifyCmWebhook(
  store: InMemoryTrustGateStore,
  params: {
    tenant_id: string;
    raw_body: string;
    signature: string;
    timestamp: string;
    nonce: string;
    artefact_id: string;
    secret: string;
  },
): void {
  store.getTenant(params.tenant_id);

  verifyCmWebhookSignatureAndTimestamp({
    raw_body: params.raw_body,
    signature: params.signature,
    timestamp: params.timestamp,
    nonce: params.nonce,
    secret: params.secret,
    now_ms: store.now().getTime(),
  });

  const nonce = params.nonce.trim();
  const artefactId = params.artefact_id.trim();
  if (
    !nonce ||
    !artefactId ||
    store.hasCmReplay(params.tenant_id, nonce) ||
    store.hasCmReplay(params.tenant_id, artefactId)
  ) {
    throw new TrustGateError(
      409,
      "cm_replay_detected",
      "Consent Manager webhook replay detected for nonce or artefact_id.",
    );
  }

  store.recordCmReplay(params.tenant_id, nonce);
  store.recordCmReplay(params.tenant_id, artefactId);
}
