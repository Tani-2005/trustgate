import type {
  AuditVerifyResponse,
  BreachesResponse,
  CurrentNoticesResponse,
  NotificationsResponse,
  PrincipalConsentsResponse,
  RightsRequestsResponse,
} from "@/lib/api";

export const fixturePrincipalConsents: PrincipalConsentsResponse = {
  principal: {
    id: "customer-100234",
    cif: "100234",
    name: "AMARDEEP",
    masked_phone: "******7019",
    language_preference: "English",
    kyc_status: "verified",
  },
  summary: { active: 2, pending: 1, expired: 1, withdrawn: 0 },
  consents: [
    {
      id: "consent-100201",
      purpose: "WhatsApp product updates",
      purpose_id: "MARKETING_WHATSAPP",
      mode: "WhatsApp",
      notice_version: "v3.2",
      status: "Active (flagged)",
      valid_from: "2026-10-12T10:42:00+05:30",
      valid_until: "2027-10-12T10:42:00+05:30",
      notification_status: "Failed",
      notification_message: "Consent active. Notification failed, retry queued.",
      notice_text:
        "We will send product updates and relevant offers on WhatsApp. You can withdraw this consent at any time.",
      content_hash: "sha256:4f72e4a77c8b3f09d0b1ea3a0c4e7a9e3b7c1d6a5f8e2c9b0a1d4e6f7c3b5a21",
      proof: {
        receipt_id: "RCP-26-100201",
        validator_status: "Approved",
        captured_at: "2026-10-12T10:42:00+05:30",
        channel: "WhatsApp customer reply",
      },
      events: [
        { at: "2026-10-12T10:41:12+05:30", event: "Notice delivered" },
        { at: "2026-10-12T10:42:00+05:30", event: "Consent captured" },
        { at: "2026-10-12T10:42:04+05:30", event: "Receipt validated" },
        { at: "2026-10-12T10:42:06+05:30", event: "Notification retry queued" },
      ],
    },
    {
      id: "consent-100202",
      purpose: "Credit bureau enquiry",
      purpose_id: "CREDIT_BUREAU_ENQUIRY",
      mode: "OTP",
      notice_version: "v2.1",
      status: "Active",
      valid_from: "2026-09-01T14:18:00+05:30",
      valid_until: "2027-09-01T14:18:00+05:30",
      notice_text:
        "We may obtain your credit information to assess this credit application. Your information will be used only for this purpose.",
      content_hash: "sha256:72ca21fbb0c81d949b95c1dd116479a45b822a4f907b73c4d2e7a9fb0a1c6d38",
      proof: {
        receipt_id: "RCP-26-100202",
        validator_status: "Approved",
        captured_at: "2026-09-01T14:18:00+05:30",
        channel: "SMS OTP",
      },
      events: [
        { at: "2026-09-01T14:17:10+05:30", event: "Notice delivered" },
        { at: "2026-09-01T14:18:00+05:30", event: "OTP verified" },
      ],
    },
    {
      id: "consent-100203",
      purpose: "Co-lending data sharing",
      purpose_id: "CO_LENDING_SHARING",
      mode: "Print handover",
      notice_version: "v1.8",
      status: "Pending",
      valid_from: "—",
      valid_until: "—",
      notice_text:
        "This request is awaiting review of the signed print handover before a consent status is issued.",
      content_hash: "sha256:03ae5cda9c10f0caddd3aab3b9e65068c6e7c8160de2c6af28bca8336f72c1d4",
      proof: {
        receipt_id: "RCP-26-100203",
        validator_status: "Pending officer review",
        captured_at: "2026-11-28T09:05:00+05:30",
        channel: "Print handover",
      },
      events: [{ at: "2026-11-28T09:05:00+05:30", event: "Print proof uploaded" }],
    },
    {
      id: "consent-100204",
      purpose: "Seasonal product offers",
      purpose_id: "MARKETING_WHATSAPP",
      mode: "OTP",
      notice_version: "v2.9",
      status: "Expired",
      valid_from: "2025-11-15T11:24:00+05:30",
      valid_until: "2026-11-15T11:24:00+05:30",
      notice_text: "This consent has expired. Renewing starts a new consent request.",
      content_hash: "sha256:2a944cb312f51918e0d7cf28c5df6a7612db8df0bc6f0ed4b145c20d7bd901fe",
      proof: { receipt_id: "RCP-25-100204", validator_status: "Approved" },
      events: [{ at: "2025-11-15T11:24:00+05:30", event: "Consent captured" }],
    },
  ],
};

export const fixtureCurrentNotices: CurrentNoticesResponse = {
  notices: [
    {
      purpose_id: "CREDIT_BUREAU_ENQUIRY",
      purpose: "Credit bureau enquiry",
      category: "Consent Required",
      notice_version: "v2.1",
      mode: "OTP",
      notice_en:
        "We request your consent to obtain your credit information for this specific application. You may withdraw this consent at any time.",
      notice_kn:
        "ಈ ನಿರ್ದಿಷ್ಟ ಅರ್ಜಿಗಾಗಿ ನಿಮ್ಮ ಕ್ರೆಡಿಟ್ ಮಾಹಿತಿಯನ್ನು ಪಡೆಯಲು ನಿಮ್ಮ ಸಮ್ಮತಿಯನ್ನು ಕೋರುತ್ತೇವೆ. ನೀವು ಯಾವುದೇ ಸಮಯದಲ್ಲಿ ಈ ಸಮ್ಮತಿಯನ್ನು ಹಿಂಪಡೆಯಬಹುದು.",
    },
    {
      purpose_id: "MARKETING_WHATSAPP",
      purpose: "WhatsApp product updates",
      category: "Consent Required",
      notice_version: "v3.2",
      mode: "WhatsApp",
      notice_en:
        "We request your consent to send product updates and relevant offers on WhatsApp.",
      notice_kn:
        "WhatsApp ಮೂಲಕ ಉತ್ಪನ್ನದ ನವೀಕರಣಗಳು ಮತ್ತು ಸಂಬಂಧಿತ ಕೊಡುಗೆಗಳನ್ನು ಕಳುಹಿಸಲು ನಿಮ್ಮ ಸಮ್ಮತಿಯನ್ನು ಕೋರುತ್ತೇವೆ.",
    },
    {
      purpose_id: "ACCOUNT_OPENING_KYC",
      purpose: "Account opening & KYC (RBI / PMLA)",
      category: "Notice Only",
      notice_version: "notice-v1",
      notice_en: "Information required for account opening and KYC obligations.",
      notice_kn: "ಖಾತೆ ತೆರೆಯುವಿಕೆ ಮತ್ತು KYC ಕರ್ತವ್ಯಗಳಿಗೆ ಅಗತ್ಯವಿರುವ ಮಾಹಿತಿ.",
    },
    {
      purpose_id: "AML_SCREENING",
      purpose: "AML screening & STR reporting",
      category: "Notice Only",
      notice_version: "notice-v1",
      notice_en: "Processing required for AML screening and STR reporting.",
      notice_kn: "AML ಪರಿಶೀಲನೆ ಮತ್ತು STR ವರದಿಗಾಗಿ ಅಗತ್ಯವಿರುವ ಪ್ರಕ್ರಿಯೆ.",
    },
    {
      purpose_id: "TRANSACTION_PROCESSING",
      purpose: "Transaction processing",
      category: "Notice Only",
      notice_version: "notice-v1",
      notice_en: "Information needed to process banking transactions.",
      notice_kn: "ಬ್ಯಾಂಕಿಂಗ್ ವ್ಯವಹಾರಗಳನ್ನು ಪ್ರಕ್ರಿಯೆಗೊಳಿಸಲು ಅಗತ್ಯವಿರುವ ಮಾಹಿತಿ.",
    },
  ],
};

export const fixtureNotifications: NotificationsResponse = {
  receipt: {
    receipt_id: "RCP-26-100201",
    validator_status: "Approved",
    consent_id: "consent-100201",
    purpose_id: "MARKETING_WHATSAPP",
    notice_version: "v3.2",
    content_hash: "sha256:4f72e4a77c8b3f09d0b1ea3a0c4e7a9e3b7c1d6a5f8e2c9b0a1d4e6f7c3b5a21",
    captured_at: "2026-10-12T10:42:00+05:30",
  },
  notifications: [
    { channel: "SMS", status: "Failed", retry_status: "Retry queued" },
    { channel: "Email", status: "Delivered", retry_status: "No retry needed" },
    { channel: "WhatsApp", status: "Pending", retry_status: "Retry queued" },
  ],
};

export const fixtureAudit: AuditVerifyResponse = {
  valid: true,
  status: "Verified",
  entries: [
    {
      event_id: "AUD-2026-008441",
      at: "2026-10-12T10:41:12+05:30",
      action: "notice.delivered",
      prev_hash: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
      hash: "sha256:5d83b94be8cfa3d6507c064cc6f7e82a1d88c911eaf53a1a0d4c6b7e9f2a1034",
    },
    {
      event_id: "AUD-2026-008442",
      at: "2026-10-12T10:42:00+05:30",
      action: "consent.captured",
      prev_hash: "sha256:5d83b94be8cfa3d6507c064cc6f7e82a1d88c911eaf53a1a0d4c6b7e9f2a1034",
      hash: "sha256:4f72e4a77c8b3f09d0b1ea3a0c4e7a9e3b7c1d6a5f8e2c9b0a1d4e6f7c3b5a21",
    },
  ],
};

export const fixtureRights: RightsRequestsResponse = {
  requests: [
    {
      id: "RIGHTS-2026-0042",
      status: "In progress",
      sla_remaining: "46 days 08 hours",
      due_at: "2027-01-15T17:00:00+05:30",
      processor_acknowledgements: [
        { processor: "Credit Bureau", status: "Acknowledged" },
        { processor: "Co-lending partner", status: "Awaiting acknowledgement" },
      ],
    },
  ],
};

export const fixtureBreaches: BreachesResponse = {
  breaches: [
    {
      id: "BR-2026-0018",
      status: "Open",
      aware_at: "2026-12-30T09:30:00+05:30",
      extension_until: "—",
      countdown_label: "18h 24m remaining",
      marker_24h: "Due in 18h 24m",
      marker_48h: "Due in 42h 24m",
      marker_60h: "Due in 54h 24m",
    },
  ],
};