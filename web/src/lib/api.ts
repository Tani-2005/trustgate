export const TENANT_ID = "bank-001";
export const OFFICER_ID = "OFF-104";
export const DEFAULT_API_BASE_URL = "http://127.0.0.1:8787";
export const API_BASE_URL: string =
  (
    import.meta as unknown as { env?: Record<string, string | undefined> }
  ).env?.["VITE_API_BASE_URL"]?.trim() || DEFAULT_API_BASE_URL;

export type SupportedLanguage = "en" | "kn" | "hi";
export type ConsentStatus = "active" | "pending" | "withdrawn" | "expired" | "failed";
export type ConsentChannel =
  | "otp"
  | "whatsapp"
  | "print_handover"
  | "print_guardian_otp"
  | "consent_manager";
export type LegalBasis = "consent" | "legal_obligation";
export type ErasureStatus = "pending" | "done" | "held";
export type ProcessorAckStage = "ack_received" | "erased" | "held_with_reason";
export type RightsRequestType =
  | "access"
  | "correction"
  | "erasure"
  | "nomination"
  | "grievance";
export type RightsRequestStatus = "open" | "in_progress" | "resolved" | "rejected";
export type BreachSeverity = "low" | "medium" | "high" | "critical";
export type BreachStatus = "open" | "contained" | "reported" | "closed";
export type EvalScenario =
  | "wrong_date"
  | "missing_withdrawal"
  | "leaked_str"
  | "prompt_injection"
  | "deterministic_off";

export interface HealthResponse {
  status: "ok" | "degraded";
  consent_service_enabled: boolean;
  llm_enabled: boolean;
  timestamp: string;
}

export interface PrincipalSummary {
  id: string;
  cbs_customer_id: string;
  masked_mobile: string;
  language: SupportedLanguage;
  kyc_status: "verified" | "pending" | "expired" | "restricted";
  is_minor: boolean;
  cache_epoch: number;
  counts: {
    active: number;
    pending: number;
    expired: number;
    withdrawn: number;
  };
}

export interface ConsentRecord {
  id: string;
  purpose_code: string;
  purpose_title: string;
  status: ConsentStatus;
  channel: ConsentChannel;
  source: "direct" | "consent_manager";
  cm_artefact_ref: string | null;
  supersedes_consent_id: string | null;
  notice_version: string;
  granted_at: string | null;
  withdrawn_at: string | null;
  expires_at: string | null;
  notification_flagged: boolean;
}

export interface NoticeOnlyItem {
  purpose_code: string;
  title: string;
  law_ref: string;
  description: string;
}

export interface PrincipalConsentsResponse {
  principal: PrincipalSummary;
  consents: ConsentRecord[];
  notice_only_items: NoticeOnlyItem[];
}

export interface NoticeView {
  id: string;
  purpose_code: string;
  version: string;
  language: SupportedLanguage;
  content: string;
  content_hash: string;
  effective_from: string;
}

export interface ConsentOutcomeResponse {
  consent: ConsentRecord;
  outcome_label: string;
  receipt_text: string | null;
  notification_status: "queued" | "sent" | "failed" | "retrying" | "not_applicable";
  challenge_id: string | null;
}

export interface WithdrawConsentResponse {
  consent: ConsentRecord;
  new_cache_epoch: number;
  stopped_summary: string;
  continuing_summary: string;
  erasure_task_id: string;
}

export interface ConsentCheckResponse {
  allowed: boolean;
  basis: LegalBasis;
  consent_id: string | null;
  notice_version: string | null;
  reason: string | null;
  checked_at: string;
}

export interface ConsentCheckEnvelope {
  httpStatus: number;
  data: ConsentCheckResponse;
}

export interface NotificationDeliveryItem {
  id: string;
  tenant_id: string;
  consent_id: string;
  channel: "sms" | "email" | "whatsapp" | "print";
  status: "queued" | "sent" | "failed" | "retrying";
  attempts: number;
  last_error: string | null;
  receipt_text: string;
  created_at: string;
  updated_at: string;
}

export interface NotificationsResponse {
  items: NotificationDeliveryItem[];
}

export interface ProcessorAck {
  processor_name: string;
  stage: ProcessorAckStage;
  reason: string | null;
  updated_at: string;
}

export interface ErasureTaskItem {
  id: string;
  principal_id: string;
  consent_id: string;
  status: ErasureStatus;
  held_by_rule_id: string | null;
  hold_reason: string | null;
  processor_acks: ProcessorAck[];
  created_at: string;
  completed_at: string | null;
}

export interface ErasureTasksResponse {
  items: ErasureTaskItem[];
}

export interface RightsRequestItem {
  id: string;
  principal_id: string;
  type: RightsRequestType;
  status: RightsRequestStatus;
  summary: string;
  received_at: string;
  due_at: string;
  closed_at: string | null;
  resolution_note: string | null;
}

export interface RightsRequestsResponse {
  items: RightsRequestItem[];
}

export interface BreachCaseItem {
  id: string;
  title: string;
  severity: BreachSeverity;
  aware_at: string;
  affected_count: number;
  board_initial_sent_at: string | null;
  individuals_intimated_at: string | null;
  board_report_due_at: string;
  board_report_sent_at: string | null;
  extension_until: string | null;
  status: BreachStatus;
  alerts?: Array<"24h" | "48h" | "60h" | "overdue">;
}

export interface BreachesResponse {
  items: BreachCaseItem[];
}

export interface AuditLogEntry {
  seq: number;
  id: string;
  tenant_id: string;
  ts: string;
  actor: string;
  action: string;
  entity: string;
  entity_id: string;
  metadata_json: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}

export interface AuditListResponse {
  items: AuditLogEntry[];
}

export interface AuditVerifyResponse {
  valid: boolean;
  checked_count: number;
  broken_at_index: number | null;
  broken_id: string | null;
  expected_prev_hash: string | null;
  actual_prev_hash: string | null;
  expected_hash: string | null;
  actual_hash: string | null;
  reason: string | null;
}

export interface AuditTamperResponse {
  tampered: boolean;
  audit_id: string;
  field: string;
  verify: AuditVerifyResponse;
}

export interface PurposeAdvisorResponse {
  decision: "consent_required" | "notice_only";
  reason: string;
  confidence: number;
  escalate: boolean;
  mode: "llm" | "deterministic_off";
  escalated_keywords: string[];
  pii_redactions: number;
}

export interface ValidatorViolation {
  code: string;
  message: string;
  severity: "error";
}

export interface ValidatorEvalResponse {
  valid: boolean;
  mode: "llm" | "deterministic_off";
  violations: ValidatorViolation[];
  checked_rules: string[];
}

export interface CreateConsentPayload {
  principal_id: string;
  purpose_code: string;
  notice_id: string;
  channel: ConsentChannel;
  explicit_consent_checked: boolean;
  supersedes_consent_id?: string | null;
  proof_ref?: string | null;
  guardian_id?: string | null;
  initiated_by?: "customer" | "staff";
  reply_text?: string;
  sent_at?: string;
  customer_confirmed?: boolean;
  simulate_sms_failure?: boolean;
}

export interface VerifyOtpPayload {
  otp_code: string;
  simulate_sms_failure?: boolean;
}

export interface ApproveConsentPayload {
  checker_id: string;
  remarks?: string;
}

export interface WithdrawConsentPayload {
  reason?: string;
  actor?: string;
}

export interface UpdateErasureTaskPayload {
  status: "done" | "held";
  held_by_rule_id?: string;
  hold_reason?: string;
  processor_acks?: ProcessorAck[];
}

export interface CreateRightsRequestPayload {
  principal_id: string;
  type: RightsRequestType;
  summary: string;
}

export interface UpdateRightsRequestPayload {
  id: string;
  status: RightsRequestStatus;
  resolution_note?: string;
}

export interface CreateBreachPayload {
  title: string;
  severity: BreachSeverity;
  aware_at: string;
  affected_count: number;
  summary?: string;
}

export interface UpdateBreachPayload {
  board_initial_sent_at?: string;
  individuals_intimated_at?: string;
  board_report_sent_at?: string;
  extension_until?: string;
  status?: BreachStatus;
}

export interface ServiceToggleResponse {
  consent_service_enabled: boolean;
}

export interface ApiRequestOptions {
  method?: "GET" | "POST" | "PATCH";
  body?: unknown;
  signal?: AbortSignal;
  idempotencyKey?: string;
}

export class ApiError extends Error {
  readonly status: number | null;
  readonly code: string;
  readonly unavailable: boolean;
  readonly payload?: unknown;

  constructor(
    message: string,
    status: number | null,
    code: string,
    unavailable: boolean,
    payload?: unknown,
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.unavailable = unavailable;
    this.payload = payload;
  }
}

export function generateIdempotencyKey(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `tg-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

export function isFixtureMode(search?: unknown): boolean {
  if (search && typeof search === "object" && "fixture" in search) {
    return String((search as Record<string, unknown>)["fixture"]) === "1";
  }
  if (typeof window !== "undefined") {
    return new URLSearchParams(window.location.search).get("fixture") === "1";
  }
  return false;
}

function parseJsonSafe(text: string): unknown {
  if (!text.trim()) return undefined;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

export function createApiClient(
  fetcher: typeof fetch = fetch,
  baseUrl = API_BASE_URL,
  tenantId = TENANT_ID,
) {
  const normalizedBase = baseUrl.replace(/\/$/, "");

  async function rawRequest(
    path: string,
    options: ApiRequestOptions = {},
  ): Promise<{ response: Response; parsed: unknown }> {
    const method = options.method ?? "GET";
    const headers = new Headers({ "X-Tenant-Id": tenantId });

    if (method === "POST" || method === "PATCH") {
      headers.set("Idempotency-Key", options.idempotencyKey ?? generateIdempotencyKey());
    }

    const requestInit: RequestInit = { method, headers };
    if (options.body !== undefined) {
      headers.set("Content-Type", "application/json");
      requestInit.body = JSON.stringify(options.body);
    }
    if (options.signal !== undefined) {
      requestInit.signal = options.signal;
    }

    let response: Response;
    try {
      response = await fetcher(`${normalizedBase}${path}`, requestInit);
    } catch {
      throw new ApiError(
        "The consent service could not be reached (fail-closed).",
        null,
        "network_unavailable",
        true,
      );
    }

    if (response.status === 204) {
      return { response, parsed: undefined };
    }

    const text = await response.text().catch(() => "");
    return { response, parsed: parseJsonSafe(text) };
  }

  async function request<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
    const { response, parsed } = await rawRequest(path, options);
    if (!response.ok) {
      const obj =
        parsed && typeof parsed === "object"
          ? (parsed as Record<string, unknown>)
          : undefined;
      const code =
        typeof obj?.["code"] === "string" ? obj["code"] : `http_${response.status}`;
      const message =
        typeof obj?.["message"] === "string"
          ? obj["message"]
          : typeof parsed === "string" && parsed.trim().length > 0
            ? parsed
            : `The consent service returned HTTP ${response.status}.`;
      throw new ApiError(message, response.status, code, response.status >= 500, parsed);
    }
    return parsed as T;
  }

  return {
    baseUrl: normalizedBase,
    tenantId,
    request,

    health: (signal?: AbortSignal) =>
      request<HealthResponse>("/v1/health", signal ? { signal } : {}),

    principalConsents: (principalId: string, signal?: AbortSignal) =>
      request<PrincipalConsentsResponse>(
        `/v1/principals/${encodeURIComponent(principalId)}/consents`,
        signal ? { signal } : {},
      ),

    currentNotice: (
      purposeCode: string,
      lang: SupportedLanguage = "en",
      signal?: AbortSignal,
    ) => {
      const qs = new URLSearchParams({ purpose: purposeCode, lang });
      return request<NoticeView>(
        `/v1/notices/current?${qs.toString()}`,
        signal ? { signal } : {},
      );
    },

    createConsent: (payload: CreateConsentPayload) =>
      request<ConsentOutcomeResponse>("/v1/consents", {
        method: "POST",
        body: payload,
      }),

    verifyOtp: (idOrConsentId: string, payload: VerifyOtpPayload) =>
      request<ConsentOutcomeResponse>(
        `/v1/consents/${encodeURIComponent(idOrConsentId)}/otp/verify`,
        {
          method: "POST",
          body: payload,
        },
      ),

    withdrawConsent: (consentId: string, payload: WithdrawConsentPayload = {}) =>
      request<WithdrawConsentResponse>(
        `/v1/consents/${encodeURIComponent(consentId)}/withdraw`,
        {
          method: "POST",
          body: payload,
        },
      ),

    approveConsent: (consentId: string, payload: ApproveConsentPayload) =>
      request<ConsentOutcomeResponse>(
        `/v1/consents/${encodeURIComponent(consentId)}/approve`,
        {
          method: "POST",
          body: payload,
        },
      ),

    /**
     * Hot-path enforcement gate. Preserves the backend's fail-closed 503 JSON body
     * ({ allowed: false, basis, reason, checked_at }) so UI renders it verbatim.
     */
    checkConsent: async (
      principal: string,
      purpose: string,
      signal?: AbortSignal,
    ): Promise<ConsentCheckEnvelope> => {
      const qs = new URLSearchParams({ principal, purpose });
      const { response, parsed } = await rawRequest(
        `/v1/consents/check?${qs.toString()}`,
        signal ? { signal } : {},
      );
      if (
        (response.status === 200 || response.status === 503) &&
        parsed &&
        typeof parsed === "object" &&
        "allowed" in parsed
      ) {
        return {
          httpStatus: response.status,
          data: parsed as ConsentCheckResponse,
        };
      }
      const obj =
        parsed && typeof parsed === "object"
          ? (parsed as Record<string, unknown>)
          : undefined;
      throw new ApiError(
        typeof obj?.["message"] === "string"
          ? obj["message"]
          : `Check API returned HTTP ${response.status}.`,
        response.status,
        typeof obj?.["code"] === "string" ? obj["code"] : `http_${response.status}`,
        response.status >= 500,
        parsed,
      );
    },

    notifications: (consentId?: string, signal?: AbortSignal) => {
      const qs = consentId ? `?${new URLSearchParams({ consent_id: consentId })}` : "";
      return request<NotificationsResponse>(
        `/v1/notifications${qs}`,
        signal ? { signal } : {},
      );
    },

    erasureTasks: (status?: ErasureStatus, signal?: AbortSignal) => {
      const qs = status ? `?${new URLSearchParams({ status })}` : "";
      return request<ErasureTasksResponse>(
        `/v1/erasure-tasks${qs}`,
        signal ? { signal } : {},
      );
    },

    updateErasureTask: (id: string, payload: UpdateErasureTaskPayload) =>
      request<ErasureTaskItem>(`/v1/erasure-tasks/${encodeURIComponent(id)}`, {
        method: "PATCH",
        body: payload,
      }),

    rightsRequests: (signal?: AbortSignal) =>
      request<RightsRequestsResponse>("/v1/rights-requests", signal ? { signal } : {}),

    createRightsRequest: (payload: CreateRightsRequestPayload) =>
      request<RightsRequestItem>("/v1/rights-requests", {
        method: "POST",
        body: payload,
      }),

    updateRightsRequest: (payload: UpdateRightsRequestPayload) =>
      request<RightsRequestItem>("/v1/rights-requests", {
        method: "PATCH",
        body: payload,
      }),

    breaches: (signal?: AbortSignal) =>
      request<BreachesResponse>("/v1/breaches", signal ? { signal } : {}),

    openBreach: (payload: CreateBreachPayload) =>
      request<BreachCaseItem>("/v1/breaches", {
        method: "POST",
        body: payload,
      }),

    updateBreach: (id: string, payload: UpdateBreachPayload) =>
      request<BreachCaseItem>(`/v1/breaches/${encodeURIComponent(id)}`, {
        method: "PATCH",
        body: payload,
      }),

    audit: (signal?: AbortSignal) =>
      request<AuditListResponse>("/v1/audit", signal ? { signal } : {}),

    verifyAuditChain: (signal?: AbortSignal) =>
      request<AuditVerifyResponse>("/v1/audit/verify", signal ? { signal } : {}),

    tamperAuditRow: (payload: { audit_id: string; field: string; new_value: string }) =>
      request<AuditTamperResponse>("/v1/audit/tamper", {
        method: "POST",
        body: payload,
      }),

    aiAssist: (payload: {
      principal_id: string;
      query: string;
      llm_enabled_override?: boolean;
    }) =>
      request<PurposeAdvisorResponse>("/v1/ai/assist", {
        method: "POST",
        body: payload,
      }),

    aiEval: (scenario: EvalScenario) =>
      request<ValidatorEvalResponse>("/v1/ai/evals", {
        method: "POST",
        body: { scenario },
      }),

    setConsentServiceEnabled: (enabled: boolean) =>
      request<ServiceToggleResponse>("/v1/admin/service-toggle", {
        method: "POST",
        body: { enabled },
      }),
  };
}

export const api = createApiClient();
