import type {
  AuditLogEntry,
  AuditVerifyResult,
  JsonObject,
} from "./audit.ts";
import type {
  ExecutionMode,
  PurposeDecision,
  SupportedLanguage,
  ValidatorResult,
} from "./validator.ts";

export type ConsentStatus =
  | "active"
  | "pending"
  | "withdrawn"
  | "expired"
  | "failed";

export type ConsentChannel =
  | "otp"
  | "whatsapp"
  | "print_handover"
  | "print_guardian_otp"
  | "consent_manager";

export type ConsentSource = "direct" | "consent_manager";
export type LegalBasis = "consent" | "legal_obligation";
export type KycStatus = "verified" | "pending" | "expired" | "restricted";
export type SpecialCategory =
  | "none"
  | "biometric_aeps"
  | "minor_account"
  | "co_lending";

export type NotificationStatus =
  | "queued"
  | "sent"
  | "failed"
  | "retrying"
  | "not_applicable";

export type ProcessorAckStage = "ack_received" | "erased" | "held_with_reason";
export type ErasureStatus = "pending" | "done" | "held";
export type RightsRequestType =
  | "access"
  | "correction"
  | "erasure"
  | "nomination"
  | "grievance";
export type RightsRequestStatus =
  | "open"
  | "in_progress"
  | "resolved"
  | "rejected";
export type BreachSeverity = "low" | "medium" | "high" | "critical";
export type BreachStatus = "open" | "contained" | "reported" | "closed";
export type OutboxStatus =
  | "pending"
  | "processing"
  | "published"
  | "retry"
  | "dead_letter";

export interface TenantRecord {
  readonly id: string;
  readonly vendor_id: string;
  readonly bank_name: string;
  readonly branch_code: string | null;
  readonly dpo_contact: string;
  readonly grievance_contact: string;
}

export interface DataPrincipalRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly cbs_customer_id: string;
  readonly masked_mobile: string;
  readonly dob: string | null;
  readonly is_minor: boolean;
  readonly guardian_id: string | null;
  readonly kyc_status: KycStatus;
  readonly language: SupportedLanguage;
  cache_epoch: number;
}

export interface LegalHoldRuleRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly law_ref: string;
  readonly description: string;
  readonly retain_days: number;
  readonly active: boolean;
}

export interface PurposeRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly code: string;
  readonly title: string;
  readonly description: string;
  readonly legal_basis: LegalBasis;
  readonly retention_days: number;
  readonly legal_hold_rule_id: string | null;
  readonly allowed_modes: readonly ConsentChannel[];
  readonly special_category: SpecialCategory;
  readonly active: boolean;
}

export interface NoticeRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly purpose_id: string;
  readonly purpose_code: string;
  readonly version: string;
  readonly language: SupportedLanguage;
  readonly content: string;
  readonly content_hash: string;
  readonly effective_from: string;
}

export interface NoticeView {
  readonly id: string;
  readonly purpose_code: string;
  readonly version: string;
  readonly language: SupportedLanguage;
  readonly content: string;
  readonly content_hash: string;
  readonly effective_from: string;
}

export interface ConsentEntity {
  readonly id: string;
  readonly tenant_id: string;
  readonly principal_id: string;
  readonly purpose_id: string;
  readonly notice_id: string;
  status: ConsentStatus;
  readonly channel: ConsentChannel;
  readonly source: ConsentSource;
  readonly cm_artefact_ref: string | null;
  readonly supersedes_consent_id: string | null;
  granted_at: string | null;
  withdrawn_at: string | null;
  expires_at: string | null;
  notification_flagged: boolean;
  proof_ref: string | null;
  approved_by: string | null;
  approved_at: string | null;
  readonly created_at: string;
  updated_at: string;
}

export interface ConsentRecordView {
  readonly id: string;
  readonly purpose_code: string;
  readonly purpose_title: string;
  readonly status: ConsentStatus;
  readonly channel: ConsentChannel;
  readonly source: ConsentSource;
  readonly cm_artefact_ref: string | null;
  readonly supersedes_consent_id: string | null;
  readonly notice_version: string;
  readonly granted_at: string | null;
  readonly withdrawn_at: string | null;
  readonly expires_at: string | null;
  readonly notification_flagged: boolean;
}

export interface ConsentEventRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly consent_id: string;
  readonly event_type: string;
  readonly ts: string;
  readonly actor: string;
  readonly payload_json: JsonObject;
  readonly idempotency_key: string | null;
}

export interface PrincipalSummaryView {
  readonly id: string;
  readonly cbs_customer_id: string;
  readonly masked_mobile: string;
  readonly language: SupportedLanguage;
  readonly kyc_status: KycStatus;
  readonly is_minor: boolean;
  readonly cache_epoch: number;
  readonly counts: {
    readonly active: number;
    readonly pending: number;
    readonly expired: number;
    readonly withdrawn: number;
  };
}

export interface NoticeOnlyItemView {
  readonly purpose_code: string;
  readonly title: string;
  readonly law_ref: string;
  readonly description: string;
}

export interface PrincipalConsentHubView {
  readonly principal: PrincipalSummaryView;
  readonly consents: readonly ConsentRecordView[];
  readonly notice_only_items: readonly NoticeOnlyItemView[];
}

export interface ConsentCheckResponse {
  readonly allowed: boolean;
  readonly basis: LegalBasis;
  readonly consent_id: string | null;
  readonly notice_version: string | null;
  readonly reason: string | null;
  readonly checked_at: string;
}

export interface ConsentOutcomeView {
  readonly consent: ConsentRecordView;
  readonly outcome_label: string;
  readonly receipt_text: string | null;
  readonly notification_status: NotificationStatus;
  readonly challenge_id: string | null;
}

export interface WithdrawConsentResponse {
  readonly consent: ConsentRecordView;
  readonly new_cache_epoch: number;
  readonly stopped_summary: string;
  readonly continuing_summary: string;
  readonly erasure_task_id: string;
}

export interface ProcessorAck {
  readonly processor_name: string;
  readonly stage: ProcessorAckStage;
  readonly reason: string | null;
  readonly updated_at: string;
}

export interface ErasureTaskRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly principal_id: string;
  readonly consent_id: string;
  status: ErasureStatus;
  held_by_rule_id: string | null;
  hold_reason: string | null;
  processor_acks: ProcessorAck[];
  readonly created_at: string;
  updated_at: string;
  completed_at: string | null;
}

export interface ErasureTaskView {
  readonly id: string;
  readonly principal_id: string;
  readonly consent_id: string;
  readonly status: ErasureStatus;
  readonly held_by_rule_id: string | null;
  readonly hold_reason: string | null;
  readonly processor_acks: readonly ProcessorAck[];
  readonly created_at: string;
  readonly completed_at: string | null;
}

export interface RightsRequestRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly principal_id: string;
  readonly type: RightsRequestType;
  status: RightsRequestStatus;
  readonly summary: string;
  readonly received_at: string;
  readonly due_at: string;
  closed_at: string | null;
  resolution_note: string | null;
}

export interface RightsRequestView {
  readonly id: string;
  readonly principal_id: string;
  readonly type: RightsRequestType;
  readonly status: RightsRequestStatus;
  readonly summary: string;
  readonly received_at: string;
  readonly due_at: string;
  readonly closed_at: string | null;
  readonly resolution_note: string | null;
}

export interface BreachCaseRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly title: string;
  readonly severity: BreachSeverity;
  readonly aware_at: string;
  readonly affected_count: number;
  board_initial_sent_at: string | null;
  individuals_intimated_at: string | null;
  readonly board_report_due_at: string;
  board_report_sent_at: string | null;
  extension_until: string | null;
  status: BreachStatus;
  readonly summary: string;
}

export interface BreachCaseView {
  readonly id: string;
  readonly title: string;
  readonly severity: BreachSeverity;
  readonly aware_at: string;
  readonly affected_count: number;
  readonly board_initial_sent_at: string | null;
  readonly individuals_intimated_at: string | null;
  readonly board_report_due_at: string;
  readonly board_report_sent_at: string | null;
  readonly extension_until: string | null;
  readonly status: BreachStatus;
  readonly alerts?: readonly ("24h" | "48h" | "60h" | "overdue")[];
}

export interface OutboxEventRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly topic: string;
  readonly aggregate_type: string;
  readonly aggregate_id: string;
  readonly payload_json: JsonObject;
  status: OutboxStatus;
  attempts: number;
  next_attempt_at: string;
  last_error: string | null;
  readonly created_at: string;
  published_at: string | null;
}

export interface IdempotencyRecord {
  readonly tenant_id: string;
  readonly key: string;
  readonly method: string;
  readonly path: string;
  readonly request_hash: string;
  readonly status_code: number;
  readonly response_json: unknown;
  readonly created_at: string;
}

export interface OtpChallengeRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly consent_id: string;
  readonly principal_id: string;
  readonly purpose_id: string;
  readonly notice_id: string;
  readonly channel: "otp" | "print_guardian_otp";
  readonly code_hash: string;
  attempts: number;
  readonly max_attempts: number;
  readonly expires_at: string;
  status: "pending" | "verified" | "failed" | "expired";
  readonly created_at: string;
}

export interface NotificationDeliveryRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly consent_id: string;
  channel: "sms" | "email" | "whatsapp" | "print";
  status: "queued" | "sent" | "failed" | "retrying";
  attempts: number;
  last_error: string | null;
  readonly receipt_text: string;
  readonly created_at: string;
  updated_at: string;
}

export interface PurposeAdvisorApiResult {
  readonly decision: PurposeDecision;
  readonly reason: string;
  readonly confidence: number;
  readonly escalate: boolean;
  readonly mode: ExecutionMode;
  readonly escalated_keywords: readonly string[];
  readonly pii_redactions: number;
}

export interface ConsentManagerArtefactRequest {
  readonly artefact_id: string;
  readonly principal_id: string;
  readonly purpose_code: string;
  readonly action: "grant" | "withdraw";
  readonly notice_version: string;
  readonly issued_at: string;
  readonly expires_at?: string | null;
}

export interface ApiErrorPayload {
  readonly code: string;
  readonly message: string;
  readonly details?: JsonObject;
}

export type AuditApiVerifyResult = AuditVerifyResult;
export type AuditApiEntry = AuditLogEntry;
export type ValidatorApiResult = ValidatorResult;

export interface HealthResponse {
  readonly status: "ok" | "degraded";
  readonly consent_service_enabled: boolean;
  readonly llm_enabled: boolean;
  readonly timestamp: string;
}
