import type {
  AuditListResponse,
  AuditVerifyResponse,
  BreachesResponse,
  ErasureTasksResponse,
  NoticeView,
  NotificationsResponse,
  PrincipalConsentsResponse,
  RightsRequestsResponse,
  SupportedLanguage,
} from "@/lib/api";

/**
 * Explicit preview fixtures loaded ONLY when `?fixture=1` is present in the URL.
 * Matches backend response shapes in `openapi.yaml` and `lovable/fixtures/customer-100234.json`.
 */
export const fixturePrincipalConsents: PrincipalConsentsResponse = {
  principal: {
    id: "prin-100234",
    cbs_customer_id: "100234",
    masked_mobile: "******7019",
    language: "en",
    kyc_status: "verified",
    is_minor: false,
    cache_epoch: 1,
    counts: {
      active: 2,
      pending: 1,
      expired: 1,
      withdrawn: 1,
    },
  },
  consents: [
    {
      id: "C-5005",
      purpose_code: "ACCOUNT_INSIGHTS",
      purpose_title: "Personalized financial insights",
      status: "active",
      channel: "otp",
      source: "direct",
      cm_artefact_ref: null,
      supersedes_consent_id: null,
      notice_version: "v1.0-en",
      granted_at: "2026-12-20T14:00:00.000Z",
      withdrawn_at: null,
      expires_at: "2027-12-20T14:00:00.000Z",
      notification_flagged: true,
    },
    {
      id: "C-5002",
      purpose_code: "CO_LENDING_SHARING",
      purpose_title: "Co-lending partner data sharing",
      status: "pending",
      channel: "print_handover",
      source: "direct",
      cm_artefact_ref: null,
      supersedes_consent_id: null,
      notice_version: "v1.0-en",
      granted_at: null,
      withdrawn_at: null,
      expires_at: null,
      notification_flagged: false,
    },
    {
      id: "C-5001",
      purpose_code: "MARKETING_WHATSAPP",
      purpose_title: "WhatsApp promotional offers",
      status: "active",
      channel: "whatsapp",
      source: "direct",
      cm_artefact_ref: null,
      supersedes_consent_id: null,
      notice_version: "v2.1-en",
      granted_at: "2026-12-01T10:00:00.000Z",
      withdrawn_at: null,
      expires_at: "2027-12-01T10:00:00.000Z",
      notification_flagged: false,
    },
    {
      id: "C-5003",
      purpose_code: "CREDIT_BUREAU_ENQUIRY",
      purpose_title: "Credit bureau enquiry",
      status: "expired",
      channel: "otp",
      source: "direct",
      cm_artefact_ref: null,
      supersedes_consent_id: null,
      notice_version: "v1.4-en",
      granted_at: "2026-01-15T09:00:00.000Z",
      withdrawn_at: null,
      expires_at: "2026-07-15T09:00:00.000Z",
      notification_flagged: false,
    },
    {
      id: "C-5004",
      purpose_code: "MARKETING_WHATSAPP",
      purpose_title: "WhatsApp promotional offers",
      status: "withdrawn",
      channel: "otp",
      source: "direct",
      cm_artefact_ref: null,
      supersedes_consent_id: null,
      notice_version: "v2.1-en",
      granted_at: "2025-11-20T08:30:00.000Z",
      withdrawn_at: "2026-10-10T11:00:00.000Z",
      expires_at: "2026-11-20T08:30:00.000Z",
      notification_flagged: false,
    },
  ],
  notice_only_items: [
    {
      purpose_code: "ACCOUNT_KYC",
      title: "Account opening & KYC (RBI/PMLA)",
      law_ref: "RBI Master Direction KYC",
      description:
        "Customer identification and due diligence mandated under RBI KYC Master Direction and PMLA.",
    },
    {
      purpose_code: "AML_SCREENING",
      title: "AML screening & regulatory reporting",
      law_ref: "PMLA 2002 Sec. 12 (5 Years)",
      description:
        "Ongoing transaction monitoring and statutory financial crime compliance under PMLA.",
    },
    {
      purpose_code: "TXN_PROCESSING",
      title: "Transaction processing",
      law_ref: "PMLA 2002 Sec. 12 (5 Years)",
      description:
        "Execution and settlement of customer-initiated banking instructions and payments.",
    },
  ],
};

export function getFixtureNotice(purposeCode: string, lang: SupportedLanguage): NoticeView {
  if (purposeCode === "CREDIT_BUREAU_ENQUIRY" && lang === "kn") {
    return {
      id: "not-cb-v14-kn",
      purpose_code: "CREDIT_BUREAU_ENQUIRY",
      version: "v1.4-kn",
      language: "kn",
      content:
        "ಸಾಲದ ಅರ್ಹತೆ ಪರಿಶೀಲನೆಗಾಗಿ ನಿಮ್ಮ ಕ್ರೆಡಿಟ್ ಸ್ಕೋರ್ ಪಡೆಯಲು 6 ತಿಂಗಳವರೆಗೆ ಕ್ರೆಡಿಟ್ ಬ್ಯೂರೋಗಳೊಂದಿಗೆ ಮಾಹಿತಿ ಹಂಚಿಕೊಳ್ಳಲಾಗುತ್ತದೆ. ನೀವು ಯಾವುದೇ ಸಮಯದಲ್ಲಿ ಸಮ್ಮತಿಯನ್ನು ಹಿಂಪಡೆಯಬಹುದು. ದೂರು: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. ಡೇಟಾ ಸಂರಕ್ಷಣಾ ಮಂಡಳಿಗೆ ದೂರು ಸಲ್ಲಿಸಬಹುದು.",
      content_hash: "preview-fixture-hash-not-verified",
      effective_from: "2026-11-13T00:00:00Z",
    };
  }
  return {
    id: `fixture-notice-${purposeCode.toLowerCase()}`,
    purpose_code: purposeCode,
    version: "v1.4-en",
    language: lang,
    content:
      "Preview fixture notice: Your data will be processed solely for the selected purpose. You may withdraw consent anytime via TrustGate or branch. Grievance: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. Unresolved grievances may be escalated to the Data Protection Board of India.",
    content_hash: "preview-fixture-hash-not-verified",
    effective_from: "2026-11-13T00:00:00Z",
  };
}

export const fixtureNotifications: NotificationsResponse = {
  items: [
    {
      id: "ntf-seed-5005",
      tenant_id: "bank-001",
      consent_id: "C-5005",
      channel: "sms",
      status: "retrying",
      attempts: 1,
      last_error: "SMS gateway timeout (504); queued for fallback retry",
      receipt_text:
        "Consent Receipt (v1.0-en): Personalized financial insights (ACCOUNT_INSIGHTS). Granted 2026-12-20, expires 2027-12-20.",
      created_at: "2026-12-20T14:00:05.000Z",
      updated_at: "2026-12-20T14:00:10.000Z",
    },
    {
      id: "ntf-seed-6001",
      tenant_id: "bank-001",
      consent_id: "C-6001",
      channel: "whatsapp",
      status: "sent",
      attempts: 1,
      last_error: null,
      receipt_text:
        "Consent Receipt (v1.4-kn): Credit bureau enquiry (CREDIT_BUREAU_ENQUIRY). Granted 2026-11-18, expires 2027-05-18.",
      created_at: "2026-11-18T09:15:04.000Z",
      updated_at: "2026-11-18T09:15:05.000Z",
    },
    {
      id: "ntf-seed-6002",
      tenant_id: "bank-001",
      consent_id: "C-6002",
      channel: "email",
      status: "sent",
      attempts: 1,
      last_error: null,
      receipt_text:
        "Consent Receipt (v2.1-en): WhatsApp promotional offers (MARKETING_WHATSAPP) via Consent Manager CM-ART-2026-0812.",
      created_at: "2026-12-02T11:30:03.000Z",
      updated_at: "2026-12-02T11:30:04.000Z",
    },
  ],
};

export const fixtureAudit: AuditListResponse = {
  items: [
    {
      seq: 1,
      id: "aud-1",
      tenant_id: "bank-001",
      ts: "2026-12-01T10:00:00.000Z",
      actor: "seed",
      action: "consent.seed.active",
      entity: "consent",
      entity_id: "C-5001",
      metadata_json: { purpose_id: "pur-mkt-wa", status: "active" },
      prev_hash: "0000000000000000000000000000000000000000000000000000000000000000",
      hash: "preview-fixture-hash-load-live-api-to-verify",
    },
  ],
};

export const fixtureAuditVerify: AuditVerifyResponse = {
  valid: true,
  checked_count: 1,
  broken_at_index: null,
  broken_id: null,
  expected_prev_hash: null,
  actual_prev_hash: null,
  expected_hash: null,
  actual_hash: null,
  reason: null,
};

export const fixtureErasureTasks: ErasureTasksResponse = {
  items: [
    {
      id: "er-seed-1",
      principal_id: "prin-100235",
      consent_id: "C-6004",
      status: "pending",
      held_by_rule_id: null,
      hold_reason: null,
      processor_acks: [
        {
          processor_name: "crm-campaign-engine",
          stage: "ack_received",
          reason: null,
          updated_at: "2026-12-12T15:21:00.000Z",
        },
        {
          processor_name: "credit-bureau-sync",
          stage: "erased",
          reason: null,
          updated_at: "2026-12-12T16:05:00.000Z",
        },
      ],
      created_at: "2026-12-12T15:20:05.000Z",
      completed_at: null,
    },
    {
      id: "er-seed-2",
      principal_id: "prin-100236",
      consent_id: "C-6007",
      status: "held",
      held_by_rule_id: "lh-pmla-5yr",
      hold_reason: "PMLA 2002 Sec. 12: mandatory 5-year retention.",
      processor_acks: [
        {
          processor_name: "nbfc-colend-partner",
          stage: "held_with_reason",
          reason: "PMLA 5yr statutory hold",
          updated_at: "2026-11-01T12:15:00.000Z",
        },
      ],
      created_at: "2026-11-01T12:00:10.000Z",
      completed_at: null,
    },
  ],
};

export const fixtureRights: RightsRequestsResponse = {
  items: [
    {
      id: "rr-seed-1",
      principal_id: "prin-100235",
      type: "access",
      status: "in_progress",
      summary: "Customer requested Kannada copy of all active consent notices & proofs.",
      received_at: "2026-12-10T09:00:00.000Z",
      due_at: "2027-03-10T09:00:00.000Z",
      closed_at: null,
      resolution_note: null,
    },
    {
      id: "rr-seed-2",
      principal_id: "prin-100236",
      type: "correction",
      status: "open",
      summary: "Update masked mobile reference after SIM replacement at branch.",
      received_at: "2026-12-22T11:30:00.000Z",
      due_at: "2027-03-22T11:30:00.000Z",
      closed_at: null,
      resolution_note: null,
    },
  ],
};

export const fixtureBreaches: BreachesResponse = {
  items: [
    {
      id: "br-seed-1",
      title: "SMS relay timeout exposing masked delivery metadata",
      severity: "high",
      aware_at: "2026-12-30T03:00:00.000Z",
      affected_count: 142,
      board_initial_sent_at: null,
      individuals_intimated_at: null,
      board_report_due_at: "2027-01-02T03:00:00.000Z",
      board_report_sent_at: null,
      extension_until: null,
      status: "open",
      alerts: ["24h"],
    },
    {
      id: "br-seed-2",
      title: "Branch print-scan temp folder retention overshoot",
      severity: "medium",
      aware_at: "2026-12-30T21:00:00.000Z",
      affected_count: 18,
      board_initial_sent_at: "2026-12-31T01:00:00.000Z",
      individuals_intimated_at: "2026-12-31T02:00:00.000Z",
      board_report_due_at: "2027-01-02T21:00:00.000Z",
      board_report_sent_at: null,
      extension_until: null,
      status: "contained",
      alerts: [],
    },
  ],
};
