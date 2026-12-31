export const TENANT_ID = "bank-001";
export const DEFAULT_API_BASE_URL = "http://127.0.0.1:8787";
export const API_BASE_URL = import.meta.env["VITE_API_BASE_URL"] ?? DEFAULT_API_BASE_URL;

export interface HealthResponse {
  status?: string;
  service_enabled?: boolean;
  consent_service_enabled?: boolean;
  message?: string;
}

export interface Principal {
  id?: string;
  cif?: string;
  name?: string;
  masked_phone?: string;
  language_preference?: string;
  kyc_status?: string;
}

export interface ConsentSummary {
  active?: number;
  pending?: number;
  expired?: number;
  withdrawn?: number;
}

export interface ConsentRecord {
  id: string;
  purpose?: string;
  purpose_id?: string;
  mode?: string;
  notice_version?: string;
  status: string;
  valid_from?: string;
  valid_until?: string;
  notice_text?: string;
  content_hash?: string;
  proof?: Record<string, unknown>;
  events?: Array<Record<string, unknown>>;
  notification_status?: string;
  notification_message?: string;
  [key: string]: unknown;
}

export interface PrincipalConsentsResponse {
  principal?: Principal;
  consents?: ConsentRecord[];
  summary?: ConsentSummary;
}

export interface NoticeRecord {
  purpose_id: string;
  purpose: string;
  category: "Consent Required" | "Notice Only" | string;
  notice_version: string;
  mode?: string;
  notice_en: string;
  notice_kn: string;
}

export interface CurrentNoticesResponse {
  notices?: NoticeRecord[];
}

export interface NotificationRecord {
  channel: string;
  status: string;
  retry_status?: string;
  updated_at?: string;
  [key: string]: unknown;
}

export interface NotificationsResponse {
  receipt?: Record<string, unknown>;
  notifications?: NotificationRecord[];
}

export interface AuditVerifyResponse {
  valid?: boolean;
  status?: string;
  entries?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface RightsRequestRecord {
  id: string;
  status?: string;
  sla_remaining?: string;
  due_at?: string;
  processor_acknowledgements?: Array<{ processor: string; status: string }>;
  [key: string]: unknown;
}

export interface RightsRequestsResponse {
  requests?: RightsRequestRecord[];
}

export interface BreachRecord {
  id: string;
  status?: string;
  aware_at?: string;
  extension_until?: string;
  countdown_label?: string;
  marker_24h?: string;
  marker_48h?: string;
  marker_60h?: string;
  [key: string]: unknown;
}

export interface BreachesResponse {
  breaches?: BreachRecord[];
}

export interface InitiateConsentPayload {
  principal_id: string;
  purpose_id: string;
  notice_version: string;
  mode: "OTP" | "WhatsApp" | "Print handover";
  consented: boolean;
  whatsapp_reply?: string;
}

export interface ConsentCheckPayload {
  principal_id: string;
  purpose_id: string;
}

export interface ApiRequestOptions {
  method?: "GET" | "POST" | "PATCH";
  body?: unknown;
  signal?: AbortSignal;
}

export class ApiError extends Error {
  readonly status: number | null;
  readonly unavailable: boolean;

  constructor(message: string, status: number | null, unavailable: boolean) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.unavailable = unavailable;
  }
}

export function createApiClient(
  fetcher: typeof fetch = fetch,
  baseUrl = API_BASE_URL,
) {
  async function request<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
    const method = options.method ?? "GET";
    const headers = new Headers({ "X-Tenant-Id": TENANT_ID });
    let body: BodyInit | undefined;

    if (method === "POST" || method === "PATCH") {
      headers.set("Idempotency-Key", crypto.randomUUID());
    }

    if (options.body instanceof FormData) {
      body = options.body;
    } else if (options.body !== undefined) {
      headers.set("Content-Type", "application/json");
      body = JSON.stringify(options.body);
    }

    let response: Response;
    try {
      const requestInit: RequestInit = {
        method,
        headers,
      };
      if (body !== undefined) requestInit.body = body;
      if (options.signal !== undefined) requestInit.signal = options.signal;
      response = await fetcher(`${baseUrl.replace(/\/$/, "")}${path}`, requestInit);
    } catch {
      throw new ApiError("The consent service could not be reached.", null, true);
    }

    if (!response.ok) {
      const responseText = await response.text().catch(() => "");
      throw new ApiError(
        responseText || `The consent service returned ${response.status}.`,
        response.status,
        response.status >= 500,
      );
    }

    if (response.status === 204) return undefined as T;

    const responseText = await response.text();
    if (!responseText) return undefined as T;
    try {
      return JSON.parse(responseText) as T;
    } catch {
      return responseText as T;
    }
  }

  return {
    request,
    health: (signal?: AbortSignal) =>
      request<HealthResponse>("/v1/health", signal === undefined ? {} : { signal }),
    principalConsents: (principalId: string, signal?: AbortSignal) =>
      request<PrincipalConsentsResponse>(
        `/v1/principals/${encodeURIComponent(principalId)}/consents`,
        signal === undefined ? {} : { signal },
      ),
    currentNotices: (signal?: AbortSignal) =>
      request<CurrentNoticesResponse>("/v1/notices/current", signal === undefined ? {} : { signal }),
    createConsent: (payload: InitiateConsentPayload, proofFile?: File) => {
      if (!proofFile) {
        return request<Record<string, unknown>>("/v1/consents", {
          method: "POST",
          body: payload,
        });
      }
      const formData = new FormData();
      formData.set("principal_id", payload.principal_id);
      formData.set("purpose_id", payload.purpose_id);
      formData.set("notice_version", payload.notice_version);
      formData.set("mode", payload.mode);
      formData.set("consented", String(payload.consented));
      formData.set("proof_file", proofFile);
      return request<Record<string, unknown>>("/v1/consents", {
        method: "POST",
        body: formData,
      });
    },
    withdrawConsent: (consentId: string) =>
      request<Record<string, unknown>>(
        `/v1/consents/${encodeURIComponent(consentId)}/withdraw`,
        { method: "POST", body: {} },
      ),
    approveConsent: (consentId: string) =>
      request<Record<string, unknown>>(
        `/v1/consents/${encodeURIComponent(consentId)}/approve`,
        { method: "POST", body: {} },
      ),
    checkConsent: (payload: ConsentCheckPayload) =>
      request<Record<string, unknown>>("/v1/consents/check", {
        method: "POST",
        body: payload,
      }),
    notifications: (signal?: AbortSignal) =>
      request<NotificationsResponse>("/v1/notifications", signal === undefined ? {} : { signal }),
    verifyAuditChain: (options: { simulate_tamper?: boolean } = {}) =>
      request<AuditVerifyResponse>("/v1/audit/verify", {
        method: "POST",
        body: options,
      }),
    rightsRequests: (signal?: AbortSignal) =>
      request<RightsRequestsResponse>("/v1/rights-requests", signal === undefined ? {} : { signal }),
    processRightsRequest: (payload: Record<string, unknown>) =>
      request<Record<string, unknown>>("/v1/rights-requests", {
        method: "POST",
        body: payload,
      }),
    breaches: (signal?: AbortSignal) =>
      request<BreachesResponse>("/v1/breaches", signal === undefined ? {} : { signal }),
    openBreach: (payload: Record<string, unknown>) =>
      request<Record<string, unknown>>("/v1/breaches", {
        method: "POST",
        body: payload,
      }),
    setConsentServiceEnabled: (enabled: boolean) =>
      request<HealthResponse>("/v1/health", {
        method: "PATCH",
        body: { consent_service_enabled: enabled },
      }),
  };
}

export const api = createApiClient();