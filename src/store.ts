import { createHash } from "node:crypto";
import {
  createAuditEntry,
  tamperAuditEntry,
  verifyAuditChain,
  type AuditLogEntry,
  type AuditVerifyResult,
  type JsonObject,
} from "./audit.ts";
import type {
  BreachCaseRecord,
  BreachCaseView,
  ConsentChannel,
  ConsentCheckResponse,
  ConsentEntity,
  ConsentEventRecord,
  ConsentRecordView,
  ConsentSource,
  ConsentStatus,
  DataPrincipalRecord,
  ErasureTaskRecord,
  ErasureTaskView,
  IdempotencyRecord,
  LegalHoldRuleRecord,
  NoticeOnlyItemView,
  NoticeRecord,
  NoticeView,
  NotificationDeliveryRecord,
  OtpChallengeRecord,
  OutboxEventRecord,
  PrincipalConsentHubView,
  ProcessorAck,
  PurposeRecord,
  RightsRequestRecord,
  RightsRequestView,
  SupportedLanguage,
  TenantRecord,
} from "./types.ts";

export class TrustGateError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly details?: JsonObject;

  constructor(
    statusCode: number,
    code: string,
    message: string,
    details?: JsonObject,
  ) {
    super(message);
    this.name = "TrustGateError";
    this.statusCode = statusCode;
    this.code = code;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

export interface CreateConsentRecordInput {
  readonly tenant_id: string;
  readonly principal_id: string;
  readonly purpose_id: string;
  readonly notice_id: string;
  readonly status: ConsentStatus;
  readonly channel: ConsentChannel;
  readonly source: ConsentSource;
  readonly cm_artefact_ref?: string | null;
  readonly supersedes_consent_id?: string | null;
  readonly granted_at?: string | null;
  readonly expires_at?: string | null;
  readonly notification_flagged?: boolean;
  readonly proof_ref?: string | null;
  readonly actor: string;
  readonly idempotency_key?: string | null;
  readonly id?: string;
}

export interface CreateBreachInput {
  readonly tenant_id: string;
  readonly title: string;
  readonly severity: BreachCaseRecord["severity"];
  readonly aware_at: string;
  readonly affected_count: number;
  readonly summary?: string;
  readonly actor: string;
}

export interface CreateRightsInput {
  readonly tenant_id: string;
  readonly principal_id: string;
  readonly type: RightsRequestRecord["type"];
  readonly summary: string;
  readonly actor: string;
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function addDaysIso(baseIso: string, days: number): string {
  const ms = new Date(baseIso).getTime();
  return new Date(ms + days * 24 * 60 * 60 * 1000).toISOString();
}

function addHoursIso(baseIso: string, hours: number): string {
  const ms = new Date(baseIso).getTime();
  return new Date(ms + hours * 60 * 60 * 1000).toISOString();
}

export function formatConsentCheckCacheKey(
  tenantId: string,
  principalId: string,
  purposeCode: string,
  epoch: number,
): string {
  return `chk:${tenantId}:${principalId}:${purposeCode}:${epoch}`;
}

/**
 * In-memory transactional store enforcing the exact PostgreSQL invariants from
 * db/schema.sql:
 *   - Strict tenant_id scoping (fails closed when tenant missing/empty)
 *   - Append-only consent_event & audit_log (Object.freeze, no mutate/delete)
 *   - Consent state-machine & renewal immutability
 *   - At most one active consent per (tenant_id, principal_id, purpose_id)
 *   - Synchronous cache_epoch bump inside withdrawal transaction
 *   - Isolated UAT tamper copy for Screen 3 Tab A simulator
 *
 * Swappable behind the same contract when DATABASE_URL points to PostgreSQL.
 */
export class InMemoryTrustGateStore {
  readonly tenants = new Map<string, TenantRecord>();
  private readonly principals = new Map<string, DataPrincipalRecord>();
  private readonly legalHoldRules = new Map<string, LegalHoldRuleRecord>();
  private readonly purposes = new Map<string, PurposeRecord>();
  private readonly notices = new Map<string, NoticeRecord>();
  private readonly consents = new Map<string, ConsentEntity>();
  private readonly consentEvents: ConsentEventRecord[] = [];
  private readonly auditLogs = new Map<string, AuditLogEntry[]>();
  private readonly uatTamperedAuditViews = new Map<string, AuditLogEntry[]>();
  private readonly erasureTasks = new Map<string, ErasureTaskRecord>();
  private readonly rightsRequests = new Map<string, RightsRequestRecord>();
  private readonly breachCases = new Map<string, BreachCaseRecord>();
  private readonly outboxEvents: OutboxEventRecord[] = [];
  private readonly idempotencyKeys = new Map<string, IdempotencyRecord>();
  private readonly cmReplayGuard = new Set<string>();
  private readonly otpChallenges = new Map<string, OtpChallengeRecord>();
  private readonly notifications = new Map<string, NotificationDeliveryRecord>();
  private readonly checkCache = new Map<string, ConsentCheckResponse>();

  private consentCounter = 5005;
  private seqCounter = 1;
  private consentServiceEnabled = true;
  private clock: () => Date;

  constructor(options?: { readonly clock?: () => Date; readonly seed?: boolean }) {
    this.clock = options?.clock ?? (() => new Date());
    if (options?.seed !== false) {
      this.seedDefaults();
    }
  }

  now(): Date {
    return this.clock();
  }

  nowIso(): string {
    return this.clock().toISOString();
  }

  isConsentServiceEnabled(): boolean {
    return this.consentServiceEnabled;
  }

  setConsentServiceEnabled(enabled: boolean): boolean {
    this.consentServiceEnabled = enabled;
    return this.consentServiceEnabled;
  }

  private assertTenant(tenantId: string): TenantRecord {
    const trimmed = tenantId.trim();
    if (!trimmed) {
      throw new TrustGateError(401, "missing_tenant", "Tenant context is required.");
    }
    const tenant = this.tenants.get(trimmed);
    if (!tenant) {
      throw new TrustGateError(403, "unknown_tenant", "Tenant not authorized.");
    }
    return tenant;
  }

  private nextId(prefix: string): string {
    const id = `${prefix}-${this.seqCounter}`;
    this.seqCounter += 1;
    return id;
  }

  nextConsentId(): string {
    this.consentCounter += 1;
    return `C-${this.consentCounter}`;
  }

  private seedDefaults(): void {
    // Tenant 1: bank-001 (matches db/seed.sql)
    this.tenants.set("bank-001", {
      id: "bank-001",
      vendor_id: "vendor-cbs-in",
      bank_name: "TrustGate Demo Co-operative Bank Ltd.",
      branch_code: "BLR-001",
      dpo_contact: "dpo@trustgatedemo.bank.in | +91-80-4000-1000",
      grievance_contact: "grievance@trustgatedemo.bank.in | +91-80-4000-1001",
    });

    // Tenant 2: bank-002 (for strict multi-tenant isolation tests)
    this.tenants.set("bank-002", {
      id: "bank-002",
      vendor_id: "vendor-cbs-in",
      bank_name: "Sahyadri Urban Co-op Bank",
      branch_code: "MYS-002",
      dpo_contact: "dpo@sahyadribank.in | +91-821-400-2000",
      grievance_contact: "grievance@sahyadribank.in | +91-821-400-2001",
    });

    // Legal hold rules
    this.legalHoldRules.set("lh-pmla-5yr", {
      id: "lh-pmla-5yr",
      tenant_id: "bank-001",
      law_ref: "PMLA 2002 Sec. 12 (5 Years)",
      description:
        "Mandatory retention of customer identity and transaction records for 5 years after relationship cessation.",
      retain_days: 1825,
      active: true,
    });
    this.legalHoldRules.set("lh-rbi-kyc", {
      id: "lh-rbi-kyc",
      tenant_id: "bank-001",
      law_ref: "RBI Master Direction KYC",
      description:
        "Statutory KYC record maintenance required for regulated banking entities.",
      retain_days: 1825,
      active: true,
    });
    this.legalHoldRules.set("lh-b2-pmla", {
      id: "lh-b2-pmla",
      tenant_id: "bank-002",
      law_ref: "PMLA 2002 Sec. 12 (5 Years)",
      description: "Mandatory PMLA record retention.",
      retain_days: 1825,
      active: true,
    });

    // Purposes for bank-001
    const purposesB1: PurposeRecord[] = [
      {
        id: "pur-kyc",
        tenant_id: "bank-001",
        code: "ACCOUNT_KYC",
        title: "Account opening & KYC (RBI/PMLA)",
        description:
          "Customer identification and due diligence mandated under RBI KYC Master Direction and PMLA.",
        legal_basis: "legal_obligation",
        retention_days: 1825,
        legal_hold_rule_id: "lh-rbi-kyc",
        allowed_modes: ["print_handover"],
        special_category: "none",
        active: true,
      },
      {
        id: "pur-aml",
        tenant_id: "bank-001",
        code: "AML_SCREENING",
        title: "AML screening & regulatory reporting",
        description:
          "Ongoing transaction monitoring and statutory financial crime compliance under PMLA.",
        legal_basis: "legal_obligation",
        retention_days: 1825,
        legal_hold_rule_id: "lh-pmla-5yr",
        allowed_modes: ["print_handover"],
        special_category: "none",
        active: true,
      },
      {
        id: "pur-txn",
        tenant_id: "bank-001",
        code: "TXN_PROCESSING",
        title: "Transaction processing",
        description:
          "Execution and settlement of customer-initiated banking instructions and payments.",
        legal_basis: "legal_obligation",
        retention_days: 1825,
        legal_hold_rule_id: "lh-pmla-5yr",
        allowed_modes: ["print_handover"],
        special_category: "none",
        active: true,
      },
      {
        id: "pur-mkt-wa",
        tenant_id: "bank-001",
        code: "MARKETING_WHATSAPP",
        title: "WhatsApp promotional offers",
        description:
          "Send product offers, festive rates, and deposit promotions over WhatsApp.",
        legal_basis: "consent",
        retention_days: 365,
        legal_hold_rule_id: null,
        allowed_modes: ["otp", "whatsapp", "print_handover", "consent_manager"],
        special_category: "none",
        active: true,
      },
      {
        id: "pur-cb",
        tenant_id: "bank-001",
        code: "CREDIT_BUREAU_ENQUIRY",
        title: "Credit bureau enquiry",
        description:
          "Fetch credit history from licensed bureaus to evaluate loan eligibility.",
        legal_basis: "consent",
        retention_days: 180,
        legal_hold_rule_id: null,
        allowed_modes: ["otp", "whatsapp", "print_handover", "consent_manager"],
        special_category: "none",
        active: true,
      },
      {
        id: "pur-colend",
        tenant_id: "bank-001",
        code: "CO_LENDING_SHARING",
        title: "Co-lending partner data sharing",
        description:
          "Share application and repayment profile with empaneled co-lending NBFC partners.",
        legal_basis: "consent",
        retention_days: 365,
        legal_hold_rule_id: null,
        allowed_modes: ["otp", "print_handover"],
        special_category: "co_lending",
        active: true,
      },
      {
        id: "pur-aeps",
        tenant_id: "bank-001",
        code: "AEPS_BIOMETRIC",
        title: "AEPS biometric verification",
        description:
          "Capture Aadhaar-enabled biometric authentication at branch micro-ATM (Print in branch required).",
        legal_basis: "consent",
        retention_days: 365,
        legal_hold_rule_id: null,
        allowed_modes: ["print_handover"],
        special_category: "biometric_aeps",
        active: true,
      },
      {
        id: "pur-minor",
        tenant_id: "bank-001",
        code: "MINOR_SAVINGS",
        title: "Minor savings account consent",
        description:
          "Verifiable guardian consent for operating a minor savings account (DPDP Sec. 9 / Rule 10).",
        legal_basis: "consent",
        retention_days: 365,
        legal_hold_rule_id: null,
        allowed_modes: ["print_guardian_otp"],
        special_category: "minor_account",
        active: true,
      },
      {
        id: "pur-insights",
        tenant_id: "bank-001",
        code: "ACCOUNT_INSIGHTS",
        title: "Personalized financial insights",
        description:
          "Analyze savings balance trends to send optional personalized financial insights.",
        legal_basis: "consent",
        retention_days: 365,
        legal_hold_rule_id: null,
        allowed_modes: ["otp", "whatsapp", "print_handover", "consent_manager"],
        special_category: "none",
        active: true,
      },
    ];
    for (const p of purposesB1) {
      this.purposes.set(p.id, p);
    }

    // Tenant 2 purpose
    this.purposes.set("pur-b2-mkt", {
      id: "pur-b2-mkt",
      tenant_id: "bank-002",
      code: "MARKETING_WHATSAPP",
      title: "WhatsApp promotional offers",
      description: "Bank-002 WhatsApp marketing offers.",
      legal_basis: "consent",
      retention_days: 365,
      legal_hold_rule_id: null,
      allowed_modes: ["otp", "whatsapp"],
      special_category: "none",
      active: true,
    });

    // Versioned notices (matches db/seed.sql exact hashes)
    const addNotice = (
      id: string,
      tenant_id: string,
      purpose_id: string,
      purpose_code: string,
      version: string,
      language: SupportedLanguage,
      content: string,
      effective_from = "2026-11-13T00:00:00Z",
    ): void => {
      this.notices.set(id, {
        id,
        tenant_id,
        purpose_id,
        purpose_code,
        version,
        language,
        content,
        content_hash: sha256Hex(content),
        effective_from,
      });
    };

    addNotice(
      "not-mkt-v21-en",
      "bank-001",
      "pur-mkt-wa",
      "MARKETING_WHATSAPP",
      "v2.1-en",
      "en",
      "We will use your masked mobile number and product segment to send promotional offers on WhatsApp for 12 months. You may withdraw consent anytime via TrustGate or branch. Grievance: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. You may escalate unresolved grievances to the Data Protection Board of India.",
    );
    addNotice(
      "not-cb-v14-en",
      "bank-001",
      "pur-cb",
      "CREDIT_BUREAU_ENQUIRY",
      "v1.4-en",
      "en",
      "We will share your KYC identifiers with licensed credit bureaus to fetch your credit score for loan assessment (valid 6 months). You may withdraw consent anytime via TrustGate or branch. Grievance: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. You may escalate unresolved grievances to the Data Protection Board of India.",
    );
    addNotice(
      "not-colend-v10-en",
      "bank-001",
      "pur-colend",
      "CO_LENDING_SHARING",
      "v1.0-en",
      "en",
      "We will share your loan application and repayment summary with our empaneled co-lending partner for underwriting (valid 12 months). You may withdraw consent anytime via TrustGate or branch. Grievance: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. You may escalate unresolved grievances to the Data Protection Board of India.",
    );
    addNotice(
      "not-insights-v10-en",
      "bank-001",
      "pur-insights",
      "ACCOUNT_INSIGHTS",
      "v1.0-en",
      "en",
      "We will analyze your savings balance trends to send optional personalized financial insights (valid 12 months). You may withdraw consent anytime via TrustGate or branch. Grievance: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. You may escalate unresolved grievances to the Data Protection Board of India.",
    );
    addNotice(
      "not-aeps-v10-en",
      "bank-001",
      "pur-aeps",
      "AEPS_BIOMETRIC",
      "v1.0-en",
      "en",
      "We will capture AEPS biometric verification in branch for authenticated transactions (valid 12 months). You may withdraw consent anytime at your branch. Grievance: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. You may escalate unresolved grievances to the Data Protection Board of India.",
    );
    addNotice(
      "not-minor-v10-en",
      "bank-001",
      "pur-minor",
      "MINOR_SAVINGS",
      "v1.0-en",
      "en",
      "Verifiable guardian consent for operating a minor savings account under DPDP Sec. 9 / Rule 10 (valid 12 months). You may withdraw consent anytime at your branch. Grievance: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. You may escalate unresolved grievances to the Data Protection Board of India.",
    );
    addNotice(
      "not-cb-v14-kn",
      "bank-001",
      "pur-cb",
      "CREDIT_BUREAU_ENQUIRY",
      "v1.4-kn",
      "kn",
      "ಸಾಲದ ಅರ್ಹತೆ ಪರಿಶೀಲನೆಗಾಗಿ ನಿಮ್ಮ ಕ್ರೆಡಿಟ್ ಸ್ಕೋರ್ ಪಡೆಯಲು 6 ತಿಂಗಳವರೆಗೆ ಕ್ರೆಡಿಟ್ ಬ್ಯೂರೋಗಳೊಂದಿಗೆ ಮಾಹಿತಿ ಹಂಚಿಕೊಳ್ಳಲಾಗುತ್ತದೆ. ನೀವು ಯಾವುದೇ ಸಮಯದಲ್ಲಿ ಸಮ್ಮತಿಯನ್ನು ಹಿಂಪಡೆಯಬಹುದು. ದೂರು: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. ಡೇಟಾ ಸಂರಕ್ಷಣಾ ಮಂಡಳಿಗೆ ದೂರು ಸಲ್ಲಿಸಬಹುದು.",
    );
    addNotice(
      "not-cb-v14-hi",
      "bank-001",
      "pur-cb",
      "CREDIT_BUREAU_ENQUIRY",
      "v1.4-hi",
      "hi",
      "ऋण पात्रता जांच के लिए 6 महीनों तक क्रेडिट ब्यूरो से आपका क्रेडिट स्कोर प्राप्त किया जाएगा। आप कभी भी सहमति वापस ले सकते हैं। शिकायत: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. डेटा संरक्षण बोर्ड से संपर्क कर सकते हैं।",
    );
    addNotice(
      "not-b2-mkt-v1",
      "bank-002",
      "pur-b2-mkt",
      "MARKETING_WHATSAPP",
      "v1.0-en",
      "en",
      "Sahyadri Bank promotional offers on WhatsApp. You may withdraw anytime. Grievance: grievance@sahyadribank.in | +91-821-400-2001. DPO: dpo@sahyadribank.in | +91-821-400-2000. Escalate to Data Protection Board of India.",
    );

    // Principals
    this.principals.set("prin-100234", {
      id: "prin-100234",
      tenant_id: "bank-001",
      cbs_customer_id: "100234",
      masked_mobile: "******7019",
      dob: "1990-04-12",
      is_minor: false,
      guardian_id: null,
      kyc_status: "verified",
      language: "en",
      cache_epoch: 1,
    });
    this.principals.set("prin-100235", {
      id: "prin-100235",
      tenant_id: "bank-001",
      cbs_customer_id: "100235",
      masked_mobile: "******8842",
      dob: "1987-08-21",
      is_minor: false,
      guardian_id: null,
      kyc_status: "verified",
      language: "kn",
      cache_epoch: 2,
    });
    this.principals.set("prin-100236", {
      id: "prin-100236",
      tenant_id: "bank-001",
      cbs_customer_id: "100236",
      masked_mobile: "******3310",
      dob: "1994-11-05",
      is_minor: false,
      guardian_id: null,
      kyc_status: "verified",
      language: "hi",
      cache_epoch: 1,
    });
    this.principals.set("prin-100237", {
      id: "prin-100237",
      tenant_id: "bank-001",
      cbs_customer_id: "100237",
      masked_mobile: "******8842",
      dob: "2012-03-14",
      is_minor: true,
      guardian_id: "prin-100235",
      kyc_status: "pending",
      language: "en",
      cache_epoch: 1,
    });
    this.principals.set("prin-b2-9001", {
      id: "prin-b2-9001",
      tenant_id: "bank-002",
      cbs_customer_id: "900001",
      masked_mobile: "******4455",
      dob: "1988-09-01",
      is_minor: false,
      guardian_id: null,
      kyc_status: "verified",
      language: "en",
      cache_epoch: 1,
    });

    // Seed Customer 100234 consents matching db/seed.sql
    const seededConsents: ConsentEntity[] = [
      {
        id: "C-5001",
        tenant_id: "bank-001",
        principal_id: "prin-100234",
        purpose_id: "pur-mkt-wa",
        notice_id: "not-mkt-v21-en",
        status: "active",
        channel: "whatsapp",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: "2026-12-01T10:00:00.000Z",
        withdrawn_at: null,
        expires_at: "2027-12-01T10:00:00.000Z",
        notification_flagged: false,
        proof_ref: "wa-reply-seed-5001",
        approved_by: null,
        approved_at: null,
        created_at: "2026-12-01T10:00:00.000Z",
        updated_at: "2026-12-01T10:00:00.000Z",
      },
      {
        id: "C-5002",
        tenant_id: "bank-001",
        principal_id: "prin-100234",
        purpose_id: "pur-colend",
        notice_id: "not-colend-v10-en",
        status: "pending",
        channel: "print_handover",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: null,
        withdrawn_at: null,
        expires_at: null,
        notification_flagged: false,
        proof_ref: "scan-form-5002.pdf",
        approved_by: null,
        approved_at: null,
        created_at: "2026-12-10T10:00:00.000Z",
        updated_at: "2026-12-10T10:00:00.000Z",
      },
      {
        id: "C-5003",
        tenant_id: "bank-001",
        principal_id: "prin-100234",
        purpose_id: "pur-cb",
        notice_id: "not-cb-v14-en",
        status: "expired",
        channel: "otp",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: "2026-01-15T09:00:00.000Z",
        withdrawn_at: null,
        expires_at: "2026-07-15T09:00:00.000Z",
        notification_flagged: false,
        proof_ref: "otp-seed-5003",
        approved_by: null,
        approved_at: null,
        created_at: "2026-01-15T09:00:00.000Z",
        updated_at: "2026-07-15T09:00:00.000Z",
      },
      {
        id: "C-5004",
        tenant_id: "bank-001",
        principal_id: "prin-100234",
        purpose_id: "pur-mkt-wa",
        notice_id: "not-mkt-v21-en",
        status: "withdrawn",
        channel: "otp",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: "2025-11-20T08:30:00.000Z",
        withdrawn_at: "2026-10-10T11:00:00.000Z",
        expires_at: "2026-11-20T08:30:00.000Z",
        notification_flagged: false,
        proof_ref: "otp-seed-5004",
        approved_by: null,
        approved_at: null,
        created_at: "2025-11-20T08:30:00.000Z",
        updated_at: "2026-10-10T11:00:00.000Z",
      },
      {
        id: "C-5005",
        tenant_id: "bank-001",
        principal_id: "prin-100234",
        purpose_id: "pur-insights",
        notice_id: "not-insights-v10-en",
        status: "active",
        channel: "otp",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: "2026-12-20T14:00:00.000Z",
        withdrawn_at: null,
        expires_at: "2027-12-20T14:00:00.000Z",
        notification_flagged: true,
        proof_ref: "otp-seed-5005",
        approved_by: null,
        approved_at: null,
        created_at: "2026-12-20T14:00:00.000Z",
        updated_at: "2026-12-20T14:00:00.000Z",
      },
      // Customer 100235 (Priya K., Kannada preference)
      {
        id: "C-6001",
        tenant_id: "bank-001",
        principal_id: "prin-100235",
        purpose_id: "pur-cb",
        notice_id: "not-cb-v14-kn",
        status: "active",
        channel: "otp",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: "2026-11-18T09:15:00.000Z",
        withdrawn_at: null,
        expires_at: "2027-05-18T09:15:00.000Z",
        notification_flagged: false,
        proof_ref: "otp-seed-6001",
        approved_by: null,
        approved_at: null,
        created_at: "2026-11-18T09:15:00.000Z",
        updated_at: "2026-11-18T09:15:00.000Z",
      },
      {
        id: "C-6002",
        tenant_id: "bank-001",
        principal_id: "prin-100235",
        purpose_id: "pur-mkt-wa",
        notice_id: "not-mkt-v21-en",
        status: "active",
        channel: "consent_manager",
        source: "consent_manager",
        cm_artefact_ref: "CM-ART-2026-0812",
        supersedes_consent_id: null,
        granted_at: "2026-12-02T11:30:00.000Z",
        withdrawn_at: null,
        expires_at: "2027-12-02T11:30:00.000Z",
        notification_flagged: false,
        proof_ref: "cm:CM-ART-2026-0812",
        approved_by: null,
        approved_at: null,
        created_at: "2026-12-02T11:30:00.000Z",
        updated_at: "2026-12-02T11:30:00.000Z",
      },
      {
        id: "C-6003",
        tenant_id: "bank-001",
        principal_id: "prin-100235",
        purpose_id: "pur-aeps",
        notice_id: "not-aeps-v10-en",
        status: "pending",
        channel: "print_handover",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: null,
        withdrawn_at: null,
        expires_at: null,
        notification_flagged: false,
        proof_ref: "branch-aeps-6003.pdf",
        approved_by: null,
        approved_at: null,
        created_at: "2026-12-28T06:45:00.000Z",
        updated_at: "2026-12-28T06:45:00.000Z",
      },
      {
        id: "C-6004",
        tenant_id: "bank-001",
        principal_id: "prin-100235",
        purpose_id: "pur-colend",
        notice_id: "not-colend-v10-en",
        status: "withdrawn",
        channel: "whatsapp",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: "2026-05-01T10:00:00.000Z",
        withdrawn_at: "2026-12-12T15:20:00.000Z",
        expires_at: "2027-05-01T10:00:00.000Z",
        notification_flagged: false,
        proof_ref: "wa-seed-6004",
        approved_by: null,
        approved_at: null,
        created_at: "2026-05-01T10:00:00.000Z",
        updated_at: "2026-12-12T15:20:00.000Z",
      },
      // Customer 100236 (Rohan D., Hindi preference)
      {
        id: "C-6005",
        tenant_id: "bank-001",
        principal_id: "prin-100236",
        purpose_id: "pur-insights",
        notice_id: "not-insights-v10-en",
        status: "active",
        channel: "whatsapp",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: "2026-11-25T13:10:00.000Z",
        withdrawn_at: null,
        expires_at: "2027-11-25T13:10:00.000Z",
        notification_flagged: false,
        proof_ref: "wa-seed-6005",
        approved_by: null,
        approved_at: null,
        created_at: "2026-11-25T13:10:00.000Z",
        updated_at: "2026-11-25T13:10:00.000Z",
      },
      {
        id: "C-6006",
        tenant_id: "bank-001",
        principal_id: "prin-100236",
        purpose_id: "pur-cb",
        notice_id: "not-cb-v14-hi",
        status: "expired",
        channel: "otp",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: "2026-02-10T09:00:00.000Z",
        withdrawn_at: null,
        expires_at: "2026-08-10T09:00:00.000Z",
        notification_flagged: false,
        proof_ref: "otp-seed-6006",
        approved_by: null,
        approved_at: null,
        created_at: "2026-02-10T09:00:00.000Z",
        updated_at: "2026-08-10T09:00:00.000Z",
      },
      {
        id: "C-6007",
        tenant_id: "bank-001",
        principal_id: "prin-100236",
        purpose_id: "pur-colend",
        notice_id: "not-colend-v10-en",
        status: "withdrawn",
        channel: "otp",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: "2026-03-01T10:00:00.000Z",
        withdrawn_at: "2026-11-01T12:00:00.000Z",
        expires_at: "2027-03-01T10:00:00.000Z",
        notification_flagged: false,
        proof_ref: "otp-seed-6007",
        approved_by: null,
        approved_at: null,
        created_at: "2026-03-01T10:00:00.000Z",
        updated_at: "2026-11-01T12:00:00.000Z",
      },
      // Customer 100237 (Aarav N., Minor account with guardian)
      {
        id: "C-6008",
        tenant_id: "bank-001",
        principal_id: "prin-100237",
        purpose_id: "pur-minor",
        notice_id: "not-minor-v10-en",
        status: "pending",
        channel: "print_guardian_otp",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: null,
        withdrawn_at: null,
        expires_at: null,
        notification_flagged: false,
        proof_ref: "guardian:prin-100235",
        approved_by: null,
        approved_at: null,
        created_at: "2026-12-27T08:00:00.000Z",
        updated_at: "2026-12-27T08:00:00.000Z",
      },
      {
        id: "C-9001",
        tenant_id: "bank-002",
        principal_id: "prin-b2-9001",
        purpose_id: "pur-b2-mkt",
        notice_id: "not-b2-mkt-v1",
        status: "active",
        channel: "whatsapp",
        source: "direct",
        cm_artefact_ref: null,
        supersedes_consent_id: null,
        granted_at: "2026-12-01T10:00:00.000Z",
        withdrawn_at: null,
        expires_at: "2027-12-01T10:00:00.000Z",
        notification_flagged: false,
        proof_ref: "wa-b2-9001",
        approved_by: null,
        approved_at: null,
        created_at: "2026-12-01T10:00:00.000Z",
        updated_at: "2026-12-01T10:00:00.000Z",
      },
    ];

    for (const c of seededConsents) {
      this.consents.set(c.id, c);
      this.appendAuditInternal(
        c.tenant_id,
        "seed",
        `consent.seed.${c.status}`,
        "consent",
        c.id,
        { purpose_id: c.purpose_id, status: c.status },
        c.created_at,
      );
    }

    // Seed receipt & notification delivery queue (mix of retrying, sent, queued)
    this.notifications.set("ntf-seed-5005", {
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
    });
    this.notifications.set("ntf-seed-6001", {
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
    });
    this.notifications.set("ntf-seed-6002", {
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
    });
    this.notifications.set("ntf-seed-6005", {
      id: "ntf-seed-6005",
      tenant_id: "bank-001",
      consent_id: "C-6005",
      channel: "print",
      status: "queued",
      attempts: 0,
      last_error: null,
      receipt_text:
        "Consent Receipt (v1.0-en): Personalized financial insights (ACCOUNT_INSIGHTS). Granted 2026-11-25, expires 2027-11-25.",
      created_at: "2026-11-25T13:10:02.000Z",
      updated_at: "2026-11-25T13:10:02.000Z",
    });

    // Seed erasure & legal-hold queue entries (for Ops Tab B richness)
    this.erasureTasks.set("er-seed-1", {
      id: "er-seed-1",
      tenant_id: "bank-001",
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
      updated_at: "2026-12-12T16:05:00.000Z",
      completed_at: null,
    });
    this.erasureTasks.set("er-seed-2", {
      id: "er-seed-2",
      tenant_id: "bank-001",
      principal_id: "prin-100236",
      consent_id: "C-6007",
      status: "held",
      held_by_rule_id: "lh-pmla-5yr",
      hold_reason: "PMLA 2002 Sec. 12: mandatory 5-year retention of co-lending KYC dossier.",
      processor_acks: [
        {
          processor_name: "nbfc-colend-partner",
          stage: "held_with_reason",
          reason: "PMLA 5yr statutory hold",
          updated_at: "2026-11-01T12:15:00.000Z",
        },
      ],
      created_at: "2026-11-01T12:00:10.000Z",
      updated_at: "2026-11-01T12:15:00.000Z",
      completed_at: null,
    });

    // Seed 90-day DPDP rights & grievance requests
    this.rightsRequests.set("rr-seed-1", {
      id: "rr-seed-1",
      tenant_id: "bank-001",
      principal_id: "prin-100235",
      type: "access",
      status: "in_progress",
      summary: "Customer requested Kannada copy of all active consent notices & proofs.",
      received_at: "2026-12-10T09:00:00.000Z",
      due_at: "2027-03-10T09:00:00.000Z",
      closed_at: null,
      resolution_note: null,
    });
    this.rightsRequests.set("rr-seed-2", {
      id: "rr-seed-2",
      tenant_id: "bank-001",
      principal_id: "prin-100236",
      type: "correction",
      status: "open",
      summary: "Update masked mobile reference after SIM replacement at branch.",
      received_at: "2026-12-22T11:30:00.000Z",
      due_at: "2027-03-22T11:30:00.000Z",
      closed_at: null,
      resolution_note: null,
    });
    this.rightsRequests.set("rr-seed-3", {
      id: "rr-seed-3",
      tenant_id: "bank-001",
      principal_id: "prin-100237",
      type: "nomination",
      status: "resolved",
      summary: "Guardian nomination recorded under DPDP Sec. 14.",
      received_at: "2026-11-05T10:00:00.000Z",
      due_at: "2027-02-03T10:00:00.000Z",
      closed_at: "2026-11-12T16:40:00.000Z",
      resolution_note: "Verified guardian identity and linked account.",
    });

    // Seed breach cases (one open past 24h marker, one contained)
    const nowMs = this.now().getTime();
    const aware30h = new Date(nowMs - 30 * 60 * 60 * 1000).toISOString();
    const due30h = new Date(nowMs + 42 * 60 * 60 * 1000).toISOString();
    this.breachCases.set("br-seed-1", {
      id: "br-seed-1",
      tenant_id: "bank-001",
      title: "SMS relay timeout exposing masked delivery metadata",
      severity: "high",
      aware_at: aware30h,
      affected_count: 142,
      board_initial_sent_at: null,
      individuals_intimated_at: null,
      board_report_due_at: due30h,
      board_report_sent_at: null,
      extension_until: null,
      status: "open",
      summary: "Third-party SMS vendor returned 504s with verbose debug headers.",
    });
    const aware12h = new Date(nowMs - 12 * 60 * 60 * 1000).toISOString();
    const due12h = new Date(nowMs + 60 * 60 * 60 * 1000).toISOString();
    this.breachCases.set("br-seed-2", {
      id: "br-seed-2",
      tenant_id: "bank-001",
      title: "Branch print-scan temp folder retention overshoot",
      severity: "medium",
      aware_at: aware12h,
      affected_count: 18,
      board_initial_sent_at: new Date(nowMs - 8 * 60 * 60 * 1000).toISOString(),
      individuals_intimated_at: new Date(nowMs - 7 * 60 * 60 * 1000).toISOString(),
      board_report_due_at: due12h,
      board_report_sent_at: null,
      extension_until: null,
      status: "contained",
      summary: "Expired temp scans cleared; automated 24h TTL policy enabled.",
    });
  }

  getTenant(tenantId: string): TenantRecord {
    return this.assertTenant(tenantId);
  }

  findPrincipal(tenantId: string, idOrCbs: string): DataPrincipalRecord | null {
    this.assertTenant(tenantId);
    const direct = this.principals.get(idOrCbs);
    if (direct && direct.tenant_id === tenantId) {
      return direct;
    }
    for (const p of this.principals.values()) {
      if (p.tenant_id === tenantId && p.cbs_customer_id === idOrCbs) {
        return p;
      }
    }
    return null;
  }

  requirePrincipal(tenantId: string, idOrCbs: string): DataPrincipalRecord {
    const p = this.findPrincipal(tenantId, idOrCbs);
    if (!p) {
      throw new TrustGateError(
        404,
        "principal_not_found",
        `Principal "${idOrCbs}" not found in tenant.`,
      );
    }
    return p;
  }

  findPurposeByCode(tenantId: string, code: string): PurposeRecord | null {
    this.assertTenant(tenantId);
    const upper = code.trim().toUpperCase();
    for (const p of this.purposes.values()) {
      if (p.tenant_id === tenantId && p.code === upper) {
        return p;
      }
    }
    return null;
  }

  getPurposeById(tenantId: string, purposeId: string): PurposeRecord {
    this.assertTenant(tenantId);
    const p = this.purposes.get(purposeId);
    if (!p || p.tenant_id !== tenantId) {
      throw new TrustGateError(404, "purpose_not_found", "Purpose not found in tenant.");
    }
    return p;
  }

  getCurrentNotice(
    tenantId: string,
    purposeCode: string,
    lang: SupportedLanguage = "en",
  ): NoticeRecord {
    this.assertTenant(tenantId);
    const purpose = this.findPurposeByCode(tenantId, purposeCode);
    if (!purpose) {
      throw new TrustGateError(
        404,
        "purpose_not_found",
        `Purpose "${purposeCode}" not found.`,
      );
    }
    let fallbackEn: NoticeRecord | null = null;
    for (const n of this.notices.values()) {
      if (n.tenant_id === tenantId && n.purpose_id === purpose.id) {
        if (n.language === lang) {
          return n;
        }
        if (n.language === "en") {
          fallbackEn = n;
        }
      }
    }
    if (fallbackEn) {
      return fallbackEn;
    }
    throw new TrustGateError(
      404,
      "notice_not_found",
      `No active notice for purpose "${purposeCode}".`,
    );
  }

  getNoticeById(tenantId: string, noticeId: string): NoticeRecord {
    this.assertTenant(tenantId);
    const n = this.notices.get(noticeId);
    if (!n || n.tenant_id !== tenantId) {
      throw new TrustGateError(404, "notice_not_found", "Notice not found in tenant.");
    }
    return n;
  }

  toNoticeView(n: NoticeRecord): NoticeView {
    return {
      id: n.id,
      purpose_code: n.purpose_code,
      version: n.version,
      language: n.language,
      content: n.content,
      content_hash: n.content_hash,
      effective_from: n.effective_from,
    };
  }

  toConsentView(c: ConsentEntity): ConsentRecordView {
    const purpose = this.purposes.get(c.purpose_id);
    const notice = this.notices.get(c.notice_id);
    return {
      id: c.id,
      purpose_code: purpose?.code ?? c.purpose_id,
      purpose_title: purpose?.title ?? c.purpose_id,
      status: c.status,
      channel: c.channel,
      source: c.source,
      cm_artefact_ref: c.cm_artefact_ref,
      supersedes_consent_id: c.supersedes_consent_id,
      notice_version: notice?.version ?? c.notice_id,
      granted_at: c.granted_at,
      withdrawn_at: c.withdrawn_at,
      expires_at: c.expires_at,
      notification_flagged: c.notification_flagged,
    };
  }

  getConsentById(tenantId: string, consentId: string): ConsentEntity {
    this.assertTenant(tenantId);
    const c = this.consents.get(consentId);
    if (!c || c.tenant_id !== tenantId) {
      throw new TrustGateError(
        404,
        "consent_not_found",
        `Consent "${consentId}" not found in tenant.`,
      );
    }
    return c;
  }

  listConsentsForPrincipal(tenantId: string, principalId: string): ConsentEntity[] {
    this.assertTenant(tenantId);
    const rows: ConsentEntity[] = [];
    for (const c of this.consents.values()) {
      if (c.tenant_id === tenantId && c.principal_id === principalId) {
        rows.push(c);
      }
    }
    rows.sort((a, b) => b.created_at.localeCompare(a.created_at));
    return rows;
  }

  getPrincipalConsentHub(
    tenantId: string,
    idOrCbs: string,
  ): PrincipalConsentHubView {
    const principal = this.requirePrincipal(tenantId, idOrCbs);
    const consents = this.listConsentsForPrincipal(tenantId, principal.id);
    const counts = { active: 0, pending: 0, expired: 0, withdrawn: 0 };
    for (const c of consents) {
      if (c.status === "active") counts.active += 1;
      else if (c.status === "pending") counts.pending += 1;
      else if (c.status === "expired") counts.expired += 1;
      else if (c.status === "withdrawn") counts.withdrawn += 1;
    }

    const noticeOnly: NoticeOnlyItemView[] = [];
    for (const p of this.purposes.values()) {
      if (p.tenant_id === tenantId && p.legal_basis === "legal_obligation") {
        const rule = p.legal_hold_rule_id
          ? this.legalHoldRules.get(p.legal_hold_rule_id)
          : undefined;
        noticeOnly.push({
          purpose_code: p.code,
          title: p.title,
          law_ref: rule?.law_ref ?? "Statutory Banking Mandate",
          description: p.description,
        });
      }
    }

    return {
      principal: {
        id: principal.id,
        cbs_customer_id: principal.cbs_customer_id,
        masked_mobile: principal.masked_mobile,
        language: principal.language,
        kyc_status: principal.kyc_status,
        is_minor: principal.is_minor,
        cache_epoch: principal.cache_epoch,
        counts,
      },
      consents: consents.map((c) => this.toConsentView(c)),
      notice_only_items: noticeOnly,
    };
  }

  /**
   * Hot-path consent check using cache key chk:{tenant_id}:{principal_id}:{purpose_code}:{epoch}.
   * Fails closed on service outage or missing/expired/withdrawn/pending consent.
   */
  checkConsent(
    tenantId: string,
    principalIdOrCbs: string,
    purposeCode: string,
  ): { readonly statusCode: 200 | 503; readonly body: ConsentCheckResponse } {
    this.assertTenant(tenantId);
    const checked_at = this.nowIso();
    const purpose = this.findPurposeByCode(tenantId, purposeCode);

    // Explicitly mapped statutory obligations remain verifiable through the
    // separate deterministic rule registry even when consent service is stopped.
    if (purpose && purpose.legal_basis === "legal_obligation") {
      return {
        statusCode: 200,
        body: {
          allowed: true,
          basis: "legal_obligation",
          consent_id: null,
          notice_version: null,
          reason: null,
          checked_at,
        },
      };
    }

    // Fail-closed when consent service is unavailable.
    if (!this.consentServiceEnabled) {
      return {
        statusCode: 503,
        body: {
          allowed: false,
          basis: "consent",
          consent_id: null,
          notice_version: null,
          reason: "service_unavailable",
          checked_at,
        },
      };
    }

    if (!purpose) {
      return {
        statusCode: 200,
        body: {
          allowed: false,
          basis: "consent",
          consent_id: null,
          notice_version: null,
          reason: "unknown_purpose",
          checked_at,
        },
      };
    }

    const principal = this.findPrincipal(tenantId, principalIdOrCbs);
    if (!principal) {
      return {
        statusCode: 200,
        body: {
          allowed: false,
          basis: "consent",
          consent_id: null,
          notice_version: null,
          reason: "principal_not_found",
          checked_at,
        },
      };
    }

    const cacheKey = formatConsentCheckCacheKey(
      tenantId,
      principal.id,
      purpose.code,
      principal.cache_epoch,
    );
    const cached = this.checkCache.get(cacheKey);
    if (cached) {
      return {
        statusCode: 200,
        body: { ...cached, checked_at },
      };
    }

    const nowMs = this.now().getTime();
    let activeConsent: ConsentEntity | null = null;
    let latestNonActive: ConsentEntity | null = null;

    for (const c of this.consents.values()) {
      if (
        c.tenant_id === tenantId &&
        c.principal_id === principal.id &&
        c.purpose_id === purpose.id
      ) {
        if (c.status === "active") {
          const expired =
            c.expires_at !== null && new Date(c.expires_at).getTime() <= nowMs;
          if (!expired) {
            activeConsent = c;
            break;
          }
        }
        if (
          !latestNonActive ||
          c.updated_at.localeCompare(latestNonActive.updated_at) > 0
        ) {
          latestNonActive = c;
        }
      }
    }

    let response: ConsentCheckResponse;
    if (activeConsent) {
      const notice = this.notices.get(activeConsent.notice_id);
      response = {
        allowed: true,
        basis: "consent",
        consent_id: activeConsent.id,
        notice_version: notice?.version ?? null,
        reason: null,
        checked_at,
      };
    } else {
      const reason = latestNonActive
        ? `consent_${latestNonActive.status}`
        : "consent_missing";
      response = {
        allowed: false,
        basis: "consent",
        consent_id: null,
        notice_version: null,
        reason,
        checked_at,
      };
    }

    this.checkCache.set(cacheKey, response);
    return { statusCode: 200, body: response };
  }

  private assertNoDuplicateActive(
    tenantId: string,
    principalId: string,
    purposeId: string,
    ignoreConsentId?: string,
  ): void {
    for (const c of this.consents.values()) {
      if (
        c.id !== ignoreConsentId &&
        c.tenant_id === tenantId &&
        c.principal_id === principalId &&
        c.purpose_id === purposeId &&
        c.status === "active"
      ) {
        throw new TrustGateError(
          409,
          "active_consent_exists",
          "An active consent already exists for this principal and purpose.",
        );
      }
    }
  }

  createConsent(input: CreateConsentRecordInput): ConsentEntity {
    this.assertTenant(input.tenant_id);
    const principal = this.requirePrincipal(input.tenant_id, input.principal_id);
    const purpose = this.getPurposeById(input.tenant_id, input.purpose_id);
    this.getNoticeById(input.tenant_id, input.notice_id);

    if (input.status === "active") {
      this.assertNoDuplicateActive(input.tenant_id, principal.id, purpose.id);
    }

    const nowIso = this.nowIso();
    const id = input.id ?? this.nextConsentId();
    const entity: ConsentEntity = {
      id,
      tenant_id: input.tenant_id,
      principal_id: principal.id,
      purpose_id: purpose.id,
      notice_id: input.notice_id,
      status: input.status,
      channel: input.channel,
      source: input.source,
      cm_artefact_ref: input.cm_artefact_ref ?? null,
      supersedes_consent_id: input.supersedes_consent_id ?? null,
      granted_at: input.granted_at ?? (input.status === "active" ? nowIso : null),
      withdrawn_at: null,
      expires_at:
        input.expires_at ??
        (input.status === "active"
          ? addDaysIso(nowIso, purpose.retention_days)
          : null),
      notification_flagged: input.notification_flagged ?? false,
      proof_ref: input.proof_ref ?? null,
      approved_by: null,
      approved_at: null,
      created_at: nowIso,
      updated_at: nowIso,
    };

    this.consents.set(entity.id, entity);
    this.appendConsentEvent(
      input.tenant_id,
      entity.id,
      `consent.${entity.status === "active" ? "granted" : entity.status}`,
      input.actor,
      {
        channel: entity.channel,
        source: entity.source,
        supersedes_consent_id: entity.supersedes_consent_id,
      },
      input.idempotency_key ?? null,
    );
    this.appendAuditInternal(
      input.tenant_id,
      input.actor,
      `consent.${entity.status === "active" ? "granted" : entity.status}`,
      "consent",
      entity.id,
      { purpose_code: purpose.code, channel: entity.channel },
    );

    if (entity.status === "active") {
      // Bump epoch so any cached allowed=false entry is immediately invalidated.
      principal.cache_epoch += 1;
      this.enqueueOutbox(input.tenant_id, "consent.granted", "consent", entity.id, {
        consent_id: entity.id,
        principal_id: principal.id,
        purpose_code: purpose.code,
      });
    }

    return entity;
  }

  transitionConsentStatus(
    tenantId: string,
    consentId: string,
    nextStatus: ConsentStatus,
    actor: string,
    extra?: {
      readonly approved_by?: string;
      readonly notification_flagged?: boolean;
      readonly idempotency_key?: string | null;
      readonly reason?: string;
    },
  ): { readonly consent: ConsentEntity; readonly newEpoch: number } {
    const consent = this.getConsentById(tenantId, consentId);
    const principal = this.requirePrincipal(tenantId, consent.principal_id);
    const purpose = this.getPurposeById(tenantId, consent.purpose_id);

    if (
      consent.status === "expired" ||
      consent.status === "withdrawn" ||
      consent.status === "failed"
    ) {
      throw new TrustGateError(
        409,
        "terminal_consent_immutable",
        `Terminal consent ${consent.id} (${consent.status}) cannot transition to ${nextStatus}. Create a new consent record instead.`,
      );
    }

    if (nextStatus !== consent.status) {
      if (
        consent.status === "active" &&
        nextStatus !== "withdrawn" &&
        nextStatus !== "expired"
      ) {
        throw new TrustGateError(
          409,
          "invalid_transition",
          `Invalid transition active -> ${nextStatus}.`,
        );
      }
    }

    if (nextStatus === "active") {
      this.assertNoDuplicateActive(tenantId, principal.id, purpose.id, consent.id);
    }

    const nowIso = this.nowIso();
    consent.status = nextStatus;
    consent.updated_at = nowIso;
    if (extra?.notification_flagged !== undefined) {
      consent.notification_flagged = extra.notification_flagged;
    }

    if (nextStatus === "active") {
      consent.granted_at = consent.granted_at ?? nowIso;
      consent.expires_at =
        consent.expires_at ?? addDaysIso(nowIso, purpose.retention_days);
      if (extra?.approved_by) {
        consent.approved_by = extra.approved_by;
        consent.approved_at = nowIso;
      }
      // Synchronous epoch bump on activation.
      principal.cache_epoch += 1;
      this.enqueueOutbox(tenantId, "consent.granted", "consent", consent.id, {
        consent_id: consent.id,
        principal_id: principal.id,
        purpose_code: purpose.code,
      });
    } else if (nextStatus === "withdrawn") {
      consent.withdrawn_at = nowIso;
      // Synchronous epoch bump inside the same withdrawal transaction.
      principal.cache_epoch += 1;
      this.enqueueOutbox(tenantId, "consent.withdrawn", "consent", consent.id, {
        consent_id: consent.id,
        principal_id: principal.id,
        purpose_code: purpose.code,
        reason: extra?.reason ?? "principal_withdrawal",
      });
    }

    const eventType =
      extra?.approved_by && nextStatus === "active"
        ? "consent.approved"
        : `consent.${nextStatus}`;
    this.appendConsentEvent(
      tenantId,
      consent.id,
      eventType,
      actor,
      {
        reason: extra?.reason ?? null,
        notification_flagged: consent.notification_flagged,
        new_cache_epoch: principal.cache_epoch,
      },
      extra?.idempotency_key ?? null,
    );
    this.appendAuditInternal(tenantId, actor, eventType, "consent", consent.id, {
      purpose_code: purpose.code,
      new_cache_epoch: principal.cache_epoch,
    });

    return { consent, newEpoch: principal.cache_epoch };
  }

  setConsentNotificationFlag(
    tenantId: string,
    consentId: string,
    flagged: boolean,
  ): ConsentEntity {
    const consent = this.getConsentById(tenantId, consentId);
    consent.notification_flagged = flagged;
    consent.updated_at = this.nowIso();
    return consent;
  }

  createErasureTask(
    tenantId: string,
    principalId: string,
    consentId: string,
    actor: string,
  ): ErasureTaskRecord {
    this.assertTenant(tenantId);
    const nowIso = this.nowIso();
    const task: ErasureTaskRecord = {
      id: this.nextId("er"),
      tenant_id: tenantId,
      principal_id: principalId,
      consent_id: consentId,
      status: "pending",
      held_by_rule_id: null,
      hold_reason: null,
      processor_acks: [
        {
          processor_name: "crm-campaign-engine",
          stage: "ack_received",
          reason: null,
          updated_at: nowIso,
        },
      ],
      created_at: nowIso,
      updated_at: nowIso,
      completed_at: null,
    };
    this.erasureTasks.set(task.id, task);
    this.enqueueOutbox(tenantId, "erasure.requested", "erasure_task", task.id, {
      erasure_task_id: task.id,
      consent_id: consentId,
      principal_id: principalId,
    });
    this.appendAuditInternal(
      tenantId,
      actor,
      "erasure.requested",
      "erasure_task",
      task.id,
      { consent_id: consentId },
    );
    return task;
  }

  listErasureTasks(
    tenantId: string,
    status?: ErasureTaskRecord["status"],
  ): ErasureTaskView[] {
    this.assertTenant(tenantId);
    const items: ErasureTaskView[] = [];
    for (const t of this.erasureTasks.values()) {
      if (t.tenant_id !== tenantId) continue;
      if (status && t.status !== status) continue;
      items.push({
        id: t.id,
        principal_id: t.principal_id,
        consent_id: t.consent_id,
        status: t.status,
        held_by_rule_id: t.held_by_rule_id,
        hold_reason: t.hold_reason,
        processor_acks: [...t.processor_acks],
        created_at: t.created_at,
        completed_at: t.completed_at,
      });
    }
    return items;
  }

  updateErasureTask(
    tenantId: string,
    taskId: string,
    update: {
      readonly status: "done" | "held";
      readonly held_by_rule_id?: string | null;
      readonly hold_reason?: string | null;
      readonly processor_acks?: readonly ProcessorAck[];
    },
    actor: string,
  ): ErasureTaskView {
    this.assertTenant(tenantId);
    const task = this.erasureTasks.get(taskId);
    if (!task || task.tenant_id !== tenantId) {
      throw new TrustGateError(404, "erasure_task_not_found", "Erasure task not found.");
    }
    if (update.status === "held") {
      if (!update.held_by_rule_id || !update.hold_reason?.trim()) {
        throw new TrustGateError(
          400,
          "legal_hold_reason_required",
          "held status requires both held_by_rule_id and non-empty hold_reason.",
        );
      }
      const rule = this.legalHoldRules.get(update.held_by_rule_id);
      if (!rule || rule.tenant_id !== tenantId) {
        throw new TrustGateError(
          400,
          "invalid_legal_hold_rule",
          `Legal hold rule "${update.held_by_rule_id}" not found in tenant.`,
        );
      }
      task.held_by_rule_id = update.held_by_rule_id;
      task.hold_reason = update.hold_reason.trim();
      task.completed_at = null;
    } else {
      task.completed_at = this.nowIso();
    }
    task.status = update.status;
    if (update.processor_acks) {
      task.processor_acks = [...update.processor_acks];
    }
    this.appendAuditInternal(
      tenantId,
      actor,
      `erasure.${update.status}`,
      "erasure_task",
      task.id,
      { held_by_rule_id: task.held_by_rule_id },
    );
    return {
      id: task.id,
      principal_id: task.principal_id,
      consent_id: task.consent_id,
      status: task.status,
      held_by_rule_id: task.held_by_rule_id,
      hold_reason: task.hold_reason,
      processor_acks: [...task.processor_acks],
      created_at: task.created_at,
      completed_at: task.completed_at,
    };
  }

  recordErasureProcessorAcks(
    tenantId: string,
    taskId: string,
    processorAcks: readonly ProcessorAck[],
    auditAction: string,
    auditMetadata: JsonObject,
    actor: string,
  ): ErasureTaskView {
    this.assertTenant(tenantId);
    const task = this.erasureTasks.get(taskId);
    if (!task || task.tenant_id !== tenantId) {
      throw new TrustGateError(404, "erasure_task_not_found", "Erasure task not found.");
    }
    task.processor_acks = [...processorAcks];
    task.updated_at = this.nowIso();
    this.appendAuditInternal(
      tenantId,
      actor,
      auditAction,
      "erasure_task",
      task.id,
      auditMetadata,
    );
    return {
      id: task.id,
      principal_id: task.principal_id,
      consent_id: task.consent_id,
      status: task.status,
      held_by_rule_id: task.held_by_rule_id,
      hold_reason: task.hold_reason,
      processor_acks: [...task.processor_acks],
      created_at: task.created_at,
      completed_at: task.completed_at,
    };
  }

  createRightsRequest(input: CreateRightsInput): RightsRequestView {
    this.assertTenant(input.tenant_id);
    const principal = this.requirePrincipal(input.tenant_id, input.principal_id);
    const received_at = this.nowIso();
    const record: RightsRequestRecord = {
      id: this.nextId("rr"),
      tenant_id: input.tenant_id,
      principal_id: principal.id,
      type: input.type,
      status: "open",
      summary: input.summary,
      received_at,
      due_at: addDaysIso(received_at, 90),
      closed_at: null,
      resolution_note: null,
    };
    this.rightsRequests.set(record.id, record);
    this.appendAuditInternal(
      input.tenant_id,
      input.actor,
      "rights_request.created",
      "rights_request",
      record.id,
      { type: record.type, due_at: record.due_at },
    );
    return { ...record };
  }

  listRightsRequests(tenantId: string): RightsRequestView[] {
    this.assertTenant(tenantId);
    return [...this.rightsRequests.values()]
      .filter((r) => r.tenant_id === tenantId)
      .map((r) => ({ ...r }));
  }

  updateRightsRequest(
    tenantId: string,
    id: string,
    status: RightsRequestRecord["status"],
    resolutionNote: string | undefined,
    actor: string,
  ): RightsRequestView {
    this.assertTenant(tenantId);
    const r = this.rightsRequests.get(id);
    if (!r || r.tenant_id !== tenantId) {
      throw new TrustGateError(404, "rights_request_not_found", "Rights request not found.");
    }
    r.status = status;
    r.closed_at = status === "resolved" || status === "rejected" ? this.nowIso() : null;
    if (resolutionNote !== undefined) {
      r.resolution_note = resolutionNote;
    }
    this.appendAuditInternal(
      tenantId,
      actor,
      `rights_request.${status}`,
      "rights_request",
      r.id,
      { status },
    );
    return { ...r };
  }

  createBreachCase(input: CreateBreachInput): BreachCaseView {
    this.assertTenant(input.tenant_id);
    const awareDate = new Date(input.aware_at);
    if (Number.isNaN(awareDate.getTime())) {
      throw new TrustGateError(400, "invalid_aware_at", "Invalid aware_at timestamp.");
    }
    const aware_at = awareDate.toISOString();
    const record: BreachCaseRecord = {
      id: this.nextId("br"),
      tenant_id: input.tenant_id,
      title: input.title,
      severity: input.severity,
      aware_at,
      affected_count: input.affected_count,
      board_initial_sent_at: null,
      individuals_intimated_at: null,
      board_report_due_at: addHoursIso(aware_at, 72),
      board_report_sent_at: null,
      extension_until: null,
      status: "open",
      summary: input.summary ?? "",
    };
    this.breachCases.set(record.id, record);
    this.enqueueOutbox(input.tenant_id, "breach.open", "breach_case", record.id, {
      breach_id: record.id,
      severity: record.severity,
      board_report_due_at: record.board_report_due_at,
    });
    this.appendAuditInternal(
      input.tenant_id,
      input.actor,
      "breach.opened",
      "breach_case",
      record.id,
      { severity: record.severity, affected_count: record.affected_count },
    );
    return this.toBreachView(record);
  }

  listBreaches(tenantId: string): BreachCaseView[] {
    this.assertTenant(tenantId);
    return [...this.breachCases.values()]
      .filter((b) => b.tenant_id === tenantId)
      .map((b) => this.toBreachView(b));
  }

  updateBreachCase(
    tenantId: string,
    id: string,
    patch: {
      readonly board_initial_sent_at?: string;
      readonly individuals_intimated_at?: string;
      readonly board_report_sent_at?: string;
      readonly extension_until?: string;
      readonly status?: BreachCaseRecord["status"];
    },
    actor: string,
  ): BreachCaseView {
    this.assertTenant(tenantId);
    const b = this.breachCases.get(id);
    if (!b || b.tenant_id !== tenantId) {
      throw new TrustGateError(404, "breach_not_found", "Breach case not found.");
    }
    if (patch.extension_until !== undefined) {
      const extMs = new Date(patch.extension_until).getTime();
      const dueMs = new Date(b.board_report_due_at).getTime();
      if (Number.isNaN(extMs) || extMs < dueMs) {
        throw new TrustGateError(
          400,
          "invalid_extension",
          "extension_until must be on or after board_report_due_at.",
        );
      }
      b.extension_until = new Date(extMs).toISOString();
    }
    if (patch.board_initial_sent_at !== undefined) {
      b.board_initial_sent_at = new Date(patch.board_initial_sent_at).toISOString();
    }
    if (patch.individuals_intimated_at !== undefined) {
      b.individuals_intimated_at = new Date(patch.individuals_intimated_at).toISOString();
    }
    if (patch.board_report_sent_at !== undefined) {
      b.board_report_sent_at = new Date(patch.board_report_sent_at).toISOString();
    }
    if (patch.status !== undefined) {
      b.status = patch.status;
    }
    this.appendAuditInternal(
      tenantId,
      actor,
      "breach.updated",
      "breach_case",
      b.id,
      { status: b.status, extension_until: b.extension_until },
    );
    return this.toBreachView(b);
  }

  private toBreachView(b: BreachCaseRecord): BreachCaseView {
    const nowMs = this.now().getTime();
    const awareMs = new Date(b.aware_at).getTime();
    const effectiveDueMs = new Date(b.extension_until ?? b.board_report_due_at).getTime();
    const elapsedHours = (nowMs - awareMs) / (60 * 60 * 1000);
    const alerts: ("24h" | "48h" | "60h" | "overdue")[] = [];
    if (!b.board_report_sent_at) {
      if (elapsedHours >= 24) alerts.push("24h");
      if (elapsedHours >= 48) alerts.push("48h");
      if (elapsedHours >= 60) alerts.push("60h");
      if (nowMs > effectiveDueMs) alerts.push("overdue");
    }
    return {
      id: b.id,
      title: b.title,
      severity: b.severity,
      aware_at: b.aware_at,
      affected_count: b.affected_count,
      board_initial_sent_at: b.board_initial_sent_at,
      individuals_intimated_at: b.individuals_intimated_at,
      board_report_due_at: b.board_report_due_at,
      board_report_sent_at: b.board_report_sent_at,
      extension_until: b.extension_until,
      status: b.status,
      alerts,
    };
  }

  appendConsentEvent(
    tenantId: string,
    consentId: string,
    eventType: string,
    actor: string,
    payload: JsonObject,
    idempotencyKey: string | null = null,
  ): ConsentEventRecord {
    const event = Object.freeze({
      id: this.nextId("ce"),
      tenant_id: tenantId,
      consent_id: consentId,
      event_type: eventType,
      ts: this.nowIso(),
      actor,
      payload_json: Object.freeze({ ...payload }),
      idempotency_key: idempotencyKey,
    });
    this.consentEvents.push(event);
    return event;
  }

  listConsentEvents(tenantId: string, consentId?: string): readonly ConsentEventRecord[] {
    this.assertTenant(tenantId);
    return this.consentEvents.filter(
      (e) => e.tenant_id === tenantId && (!consentId || e.consent_id === consentId),
    );
  }

  appendAuditInternal(
    tenantId: string,
    actor: string,
    action: string,
    entity: string,
    entityId: string,
    metadata: JsonObject = {},
    ts?: string,
  ): AuditLogEntry {
    const list = this.auditLogs.get(tenantId) ?? [];
    const prev = list.length > 0 ? list[list.length - 1] : null;
    const entry = createAuditEntry(
      {
        tenant_id: tenantId,
        id: this.nextId("aud"),
        ts: ts ?? this.nowIso(),
        actor,
        action,
        entity,
        entity_id: entityId,
        metadata_json: metadata,
      },
      prev,
    );
    list.push(entry);
    this.auditLogs.set(tenantId, list);
    return entry;
  }

  listAuditEntries(tenantId: string): readonly AuditLogEntry[] {
    this.assertTenant(tenantId);
    const tampered = this.uatTamperedAuditViews.get(tenantId);
    if (tampered) {
      return tampered;
    }
    return [...(this.auditLogs.get(tenantId) ?? [])];
  }

  verifyAudit(tenantId: string): AuditVerifyResult {
    const entries = this.listAuditEntries(tenantId);
    return verifyAuditChain(entries, { expectedTenantId: tenantId });
  }

  /**
   * UAT-only simulator: modifies a row in an isolated sandbox copy without
   * mutating the immutable append-only audit chain.
   */
  simulateAuditTamper(
    tenantId: string,
    auditId: string,
    field: string,
    newValue: string,
  ): AuditLogEntry[] {
    const source = this.listAuditEntries(tenantId);
    if (!source.some((e) => e.id === auditId)) {
      throw new TrustGateError(404, "audit_entry_not_found", "Audit row not found.");
    }
    const allowedPatchFields = new Set([
      "actor",
      "action",
      "entity",
      "entity_id",
      "ts",
      "prev_hash",
      "hash",
    ]);
    if (!allowedPatchFields.has(field)) {
      throw new TrustGateError(400, "invalid_tamper_field", `Cannot tamper field "${field}".`);
    }
    const patched = tamperAuditEntry(source, auditId, { [field]: newValue });
    this.uatTamperedAuditViews.set(tenantId, patched);
    return patched;
  }

  resetAuditTamperSimulation(tenantId: string): void {
    this.uatTamperedAuditViews.delete(tenantId);
  }

  enqueueOutbox(
    tenantId: string,
    topic: string,
    aggregateType: string,
    aggregateId: string,
    payload: JsonObject,
  ): OutboxEventRecord {
    const nowIso = this.nowIso();
    const record: OutboxEventRecord = {
      id: this.nextId("obx"),
      tenant_id: tenantId,
      topic,
      aggregate_type: aggregateType,
      aggregate_id: aggregateId,
      payload_json: payload,
      status: "pending",
      attempts: 0,
      next_attempt_at: nowIso,
      last_error: null,
      created_at: nowIso,
      published_at: null,
    };
    this.outboxEvents.push(record);
    return record;
  }

  listOutboxEvents(tenantId?: string): OutboxEventRecord[] {
    return tenantId
      ? this.outboxEvents.filter((e) => e.tenant_id === tenantId)
      : [...this.outboxEvents];
  }

  getIdempotency(tenantId: string, key: string): IdempotencyRecord | undefined {
    return this.idempotencyKeys.get(`${tenantId}::${key}`);
  }

  setIdempotency(record: IdempotencyRecord): void {
    this.idempotencyKeys.set(`${record.tenant_id}::${record.key}`, record);
  }

  hasCmReplay(tenantId: string, nonceOrArtefactId: string): boolean {
    return this.cmReplayGuard.has(`${tenantId}::${nonceOrArtefactId}`);
  }

  recordCmReplay(tenantId: string, nonceOrArtefactId: string): void {
    this.cmReplayGuard.add(`${tenantId}::${nonceOrArtefactId}`);
  }

  saveOtpChallenge(challenge: OtpChallengeRecord): void {
    this.otpChallenges.set(challenge.id, challenge);
  }

  findOtpChallengeByIdOrConsent(
    tenantId: string,
    idOrConsentId: string,
  ): OtpChallengeRecord | null {
    this.assertTenant(tenantId);
    const direct = this.otpChallenges.get(idOrConsentId);
    if (direct && direct.tenant_id === tenantId) {
      return direct;
    }
    for (const ch of this.otpChallenges.values()) {
      if (ch.tenant_id === tenantId && ch.consent_id === idOrConsentId) {
        return ch;
      }
    }
    return null;
  }

  saveNotification(record: NotificationDeliveryRecord): void {
    this.notifications.set(record.id, record);
  }

  listNotifications(tenantId: string, consentId?: string): NotificationDeliveryRecord[] {
    this.assertTenant(tenantId);
    return [...this.notifications.values()].filter(
      (n) => n.tenant_id === tenantId && (!consentId || n.consent_id === consentId),
    );
  }

  newRecordId(prefix: string): string {
    return this.nextId(prefix);
  }

  getCacheSize(): number {
    return this.checkCache.size;
  }
}
