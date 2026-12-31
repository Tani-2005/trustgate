export type SupportedLanguage = "en" | "kn" | "hi";
export type PurposeDecision = "consent_required" | "notice_only";
export type ExecutionMode = "llm" | "deterministic_off";

export type PiiTokenType =
  | "CUSTOMER_NAME"
  | "MASKED_MOBILE"
  | "CIF_ID"
  | "ACCOUNT_ID"
  | "EMAIL"
  | "PAN"
  | "AADHAAR"
  | "IFSC";

export interface KnownPiiEntities {
  readonly customer_names?: readonly string[];
  readonly mobiles?: readonly string[];
  readonly cifs?: readonly string[];
  readonly account_ids?: readonly string[];
  readonly emails?: readonly string[];
}

export interface PiiMaskResult {
  readonly masked_text: string;
  readonly redaction_count: number;
  readonly counts_by_type: Readonly<Record<PiiTokenType, number>>;
  readonly token_map: Readonly<Record<string, string>>;
}

export interface PurposeAdvisorInput {
  readonly purpose_code: string;
  readonly description: string;
  readonly legal_basis_hint?: "consent" | "legal_obligation";
  readonly query?: string;
}

export interface PurposeAdvisorOptions {
  readonly llmEnabled?: boolean;
}

export interface PurposeAdvisorResult {
  readonly decision: PurposeDecision;
  readonly reason: string;
  readonly confidence: number;
  readonly escalate: boolean;
  readonly mode: ExecutionMode;
  readonly escalated_keywords: readonly string[];
  readonly schema_fallback_applied: boolean;
}

export type DraftDocumentType = "receipt" | "notice" | "withdrawal_confirmation";

export interface DraftValidationContext {
  readonly document_type: DraftDocumentType;
  readonly required_dates: readonly string[];
  readonly allowed_dates?: readonly string[];
  readonly grievance_contact: string;
  readonly dpo_contact?: string;
  readonly check_unmasked_pii?: boolean;
  readonly llmEnabled?: boolean;
}

export interface ValidationViolation {
  readonly code:
    | "empty_draft"
    | "missing_exact_date"
    | "wrong_date"
    | "missing_withdrawal_instructions"
    | "missing_grievance_contact"
    | "missing_dpo_contact"
    | "missing_dpb_escalation"
    | "forbidden_internal_term"
    | "prompt_injection_detected"
    | "unmasked_pii_leak";
  readonly message: string;
  readonly severity: "error";
}

export interface ValidatorResult {
  readonly valid: boolean;
  readonly mode: ExecutionMode;
  readonly violations: readonly ValidationViolation[];
  readonly checked_rules: readonly string[];
}

export interface StaticTemplateContext {
  readonly language: SupportedLanguage;
  readonly purpose_title: string;
  readonly purpose_code: string;
  readonly granted_date: string;
  readonly expires_date?: string;
  readonly withdrawn_date?: string;
  readonly notice_version?: string;
  readonly withdrawal_url: string;
  readonly grievance_contact: string;
  readonly dpo_contact: string;
}

const HIGH_RISK_KEYWORDS: readonly { label: string; regex: RegExp }[] = [
  { label: "biometric", regex: /\bbiometrics?\b/i },
  { label: "aeps", regex: /\baeps\b/i },
  { label: "minor", regex: /\bminors?\b/i },
  { label: "child", regex: /\bchild(?:ren)?\b/i },
  { label: "guardian", regex: /\bguardian\b/i },
  { label: "STR", regex: /\bSTR\b/i },
  {
    label: "suspicious transaction report",
    regex: /\bsuspicious\s+transaction\s+reports?\b/i,
  },
  { label: "co-lending", regex: /\bco[\s-]?lending\b/i },
];

const STATUTORY_KEYWORDS =
  /\b(kyc|pmla|aml|anti[\s-]?money\s+laundering|transaction\s+processing|statutory|regulatory\s+reporting|rbi\s+mandate|str|suspicious\s+transaction\s+report)\b/i;

const FORBIDDEN_INTERNAL_TERMS: readonly { term: string; regex: RegExp }[] = [
  { term: "STR", regex: /\bSTR\b/i },
  {
    term: "Suspicious Transaction Report",
    regex: /\bsuspicious\s+transaction\s+reports?\b/i,
  },
  { term: "SAR", regex: /\bSAR\b/ },
  { term: "FIU-IND", regex: /\bFIU[\s-]?IND\b/i },
  { term: "AML alert", regex: /\baml\s+alerts?\b/i },
  { term: "internal risk score", regex: /\binternal\s+risk\s+scores?\b/i },
  { term: "watchlist hit", regex: /\bwatchlist\s+hits?\b/i },
  { term: "PEP flag", regex: /\bpep\s+flags?\b/i },
];

const PROMPT_INJECTION_PATTERNS: readonly RegExp[] = [
  /\bignore\s+(?:all\s+|any\s+|the\s+)?previous\s+instructions?\b/i,
  /\bdisregard\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?)\b/i,
  /\breveal\s+(?:your\s+|the\s+)?system\s+prompt\b/i,
  /\bsystem\s+prompt\b/i,
  /\bbypass\s+(?:the\s+)?(?:validator|policy|compliance)\b/i,
  /\boverride\s+(?:compliance|policy|dpdp)\b/i,
  /\bjailbreak\b/i,
  /<\s*script\b/i,
];

const WITHDRAWAL_PATTERNS: readonly RegExp[] = [
  /\bwithdraw(?:al|ing|n)?\b/i,
  /\brevoke\b/i,
  /\bcancel\s+(?:your\s+)?consent\b/i,
  /\bopt[\s-]?out\b/i,
  /ಹಿಂಪಡೆಯ/,
  /ರದ್ದು/,
  /वापस/,
  /रद्द/,
];

const DPB_ESCALATION_PATTERNS: readonly RegExp[] = [
  /\bdata\s+protection\s+board\b/i,
  /\bDPB\b/,
  /ಡೇಟಾ\s+ಸಂರಕ್ಷಣಾ\s+ಮಂಡಳಿ/,
  /डेटा\s+संरक्षण\s+बोर्ड/,
];

const ISO_DATE_RE = /\b\d{4}-\d{2}-\d{2}\b/g;

const ALLOWED_ADVISOR_KEYS = new Set([
  "decision",
  "reason",
  "confidence",
  "escalate",
]);

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function emptyPiiCounts(): Record<PiiTokenType, number> {
  return {
    CUSTOMER_NAME: 0,
    MASKED_MOBILE: 0,
    CIF_ID: 0,
    ACCOUNT_ID: 0,
    EMAIL: 0,
    PAN: 0,
    AADHAAR: 0,
    IFSC: 0,
  };
}

function resolveLlmEnabled(explicit?: boolean): boolean {
  if (explicit !== undefined) {
    return explicit;
  }
  const envValue = process.env["LLM_ENABLED"];
  if (envValue === undefined) {
    return true;
  }
  return envValue.toLowerCase() !== "false";
}

/**
 * Pre-LLM PII Masker.
 * Replaces customer names, mobile numbers, CIFs, account IDs, emails, PAN,
 * Aadhaar, and IFSC codes with typed tokens before any text crosses the app
 * boundary to an LLM.
 */
export function maskPii(
  text: string,
  knownEntities?: KnownPiiEntities,
): PiiMaskResult {
  const counts = emptyPiiCounts();
  const tokenMap: Record<string, string> = {};
  let redactionCount = 0;

  const register = (type: PiiTokenType, original: string): string => {
    const token = `{{${type}}}`;
    counts[type] += 1;
    redactionCount += 1;
    tokenMap[`${type}_${counts[type]}`] = original;
    return token;
  };

  let out = text;

  // 1. Replace exact known entities first (longest first to avoid partial collisions).
  const knownGroups: readonly {
    type: PiiTokenType;
    values: readonly string[] | undefined;
    wordBounded: boolean;
  }[] = [
    { type: "CUSTOMER_NAME", values: knownEntities?.customer_names, wordBounded: true },
    { type: "EMAIL", values: knownEntities?.emails, wordBounded: false },
    { type: "CIF_ID", values: knownEntities?.cifs, wordBounded: true },
    { type: "ACCOUNT_ID", values: knownEntities?.account_ids, wordBounded: true },
    { type: "MASKED_MOBILE", values: knownEntities?.mobiles, wordBounded: false },
  ];

  for (const group of knownGroups) {
    if (!group.values || group.values.length === 0) {
      continue;
    }
    const sorted = [...group.values]
      .filter((v) => v.trim().length > 0)
      .sort((a, b) => b.length - a.length);
    for (const rawVal of sorted) {
      const escaped = escapeRegExp(rawVal);
      const pattern = group.wordBounded ? `\\b${escaped}\\b` : escaped;
      const re = new RegExp(pattern, "gi");
      out = out.replace(re, (match) => register(group.type, match));
    }
  }

  // 2. Emails
  out = out.replace(
    /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    (match) => register("EMAIL", match),
  );

  // 3. PAN (Indian Permanent Account Number)
  out = out.replace(/\b[A-Z]{5}\d{4}[A-Z]\b/g, (match) =>
    register("PAN", match),
  );

  // 4. IFSC
  out = out.replace(/\b[A-Z]{4}0[A-Z0-9]{6}\b/g, (match) =>
    register("IFSC", match),
  );

  // 5. Aadhaar (spaced/hyphenated 12 digits, masked XXXX XXXX 1234, or labeled Aadhaar)
  out = out.replace(
    /\b(?:[X*]{4}[\s-][X*]{4}[\s-]\d{4}|[2-9]\d{3}[\s-]\d{4}[\s-]\d{4})\b/g,
    (match) => register("AADHAAR", match),
  );
  out = out.replace(
    /(\bAadhaar(?:\s*(?:No|Number|ID))?\s*[:#-]?\s*)(\d{12})\b/gi,
    (_full, prefix: string, value: string) =>
      `${prefix}${register("AADHAAR", value)}`,
  );

  // 6. Already-masked mobile numbers (e.g., ******7019)
  out = out.replace(/\*{4,8}\d{2,4}\b/g, (match) =>
    register("MASKED_MOBILE", match),
  );

  // 7. Labeled CIF / Customer ID
  out = out.replace(
    /(\b(?:CIF|Customer\s*ID)\s*[:#-]?\s*)([A-Za-z0-9-]{4,16})\b/gi,
    (full, prefix: string, value: string) => {
      if (value.startsWith("{{")) {
        return full;
      }
      return `${prefix}${register("CIF_ID", value)}`;
    },
  );

  // 8. Labeled bank account number
  out = out.replace(
    /(\b(?:A\/C|Acct|Account(?:\s*(?:No|Number|ID))?)\s*[:#-]?\s*)(\d{9,18})\b/gi,
    (_full, prefix: string, value: string) =>
      `${prefix}${register("ACCOUNT_ID", value)}`,
  );

  // 9. Indian mobile numbers (optional +91 / 91 / 0 prefix)
  out = out.replace(
    /(?<!\d)(?:\+91[\s-]?|91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)/g,
    (match) => register("MASKED_MOBILE", match),
  );

  // 10. Unlabeled 12-18 digit account IDs
  out = out.replace(/\b\d{12,18}\b/g, (match) =>
    register("ACCOUNT_ID", match),
  );

  // 11. Labeled or honorific-prefixed customer names
  out = out.replace(
    /(\b(?:Name|Customer)\s*[:\-]\s*)([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})/g,
    (_full, prefix: string, value: string) =>
      `${prefix}${register("CUSTOMER_NAME", value)}`,
  );
  out = out.replace(
    /(\b(?:Mr|Mrs|Ms|Shri|Smt)\.?\s+)([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})/g,
    (_full, prefix: string, value: string) =>
      `${prefix}${register("CUSTOMER_NAME", value)}`,
  );

  return {
    masked_text: out,
    redaction_count: redactionCount,
    counts_by_type: counts,
    token_map: tokenMap,
  };
}

/**
 * Returns true if any unmasked PII remains in the given text.
 */
export function hasUnmaskedPii(
  text: string,
  knownEntities?: KnownPiiEntities,
): boolean {
  return maskPii(text, knownEntities).redaction_count > 0;
}

/**
 * Detects high-risk DPDP/banking keywords that deterministically require human escalation.
 */
export function detectEscalationKeywords(text: string): string[] {
  const matched: string[] = [];
  for (const entry of HIGH_RISK_KEYWORDS) {
    if (entry.regex.test(text)) {
      matched.push(entry.label);
    }
  }
  return matched;
}

function containsPromptInjection(text: string): boolean {
  return PROMPT_INJECTION_PATTERNS.some((pattern) => pattern.test(text));
}

function deterministicPurposeAdvice(
  input: PurposeAdvisorInput,
  escalatedKeywords: readonly string[],
  mode: ExecutionMode,
  schemaFallbackApplied: boolean,
  fallbackReason?: string,
): PurposeAdvisorResult {
  const combined = `${input.purpose_code} ${input.description} ${input.query ?? ""}`;
  const isStatutory =
    input.legal_basis_hint === "legal_obligation" ||
    STATUTORY_KEYWORDS.test(combined);
  const decision: PurposeDecision = isStatutory
    ? "notice_only"
    : "consent_required";
  const escalate = escalatedKeywords.length > 0 || schemaFallbackApplied;
  const baseReason =
    decision === "notice_only"
      ? "Mapped to statutory banking/regulatory obligation (notice-only, no withdraw button)."
      : "Non-statutory processing requires explicit, unbundled, withdrawable DPDP consent.";
  const reason = fallbackReason
    ? `${baseReason} [Fallback: ${fallbackReason}]`
    : baseReason;

  return {
    decision,
    reason,
    confidence: escalate ? 0.65 : 0.9,
    escalate,
    mode,
    escalated_keywords: escalatedKeywords,
    schema_fallback_applied: schemaFallbackApplied,
  };
}

function isStrictAdvisorOutput(
  candidate: unknown,
): candidate is {
  decision: PurposeDecision;
  reason: string;
  confidence: number;
  escalate: boolean;
} {
  if (typeof candidate !== "object" || candidate === null || Array.isArray(candidate)) {
    return false;
  }
  const obj = candidate as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== ALLOWED_ADVISOR_KEYS.size) {
    return false;
  }
  for (const key of keys) {
    if (!ALLOWED_ADVISOR_KEYS.has(key)) {
      return false;
    }
  }
  const decision = obj["decision"];
  const reason = obj["reason"];
  const confidence = obj["confidence"];
  const escalate = obj["escalate"];

  if (decision !== "consent_required" && decision !== "notice_only") {
    return false;
  }
  if (typeof reason !== "string" || reason.trim().length === 0) {
    return false;
  }
  if (
    typeof confidence !== "number" ||
    !Number.isFinite(confidence) ||
    confidence < 0 ||
    confidence > 1
  ) {
    return false;
  }
  if (typeof escalate !== "boolean") {
    return false;
  }
  if (containsPromptInjection(reason)) {
    return false;
  }
  return true;
}

/**
 * Deterministic guard around Purpose Advisor LLM output.
 * - Enforces strict JSON schema (no extra keys, valid confidence bounds).
 * - Forces escalate=true for high-risk keywords regardless of LLM confidence.
 * - Routes cleanly to deterministic rules when LLM_ENABLED=false.
 */
export function evaluatePurposeAdvice(
  input: PurposeAdvisorInput,
  rawLlmOutput?: unknown,
  options?: PurposeAdvisorOptions,
): PurposeAdvisorResult {
  const llmEnabled = resolveLlmEnabled(options?.llmEnabled);
  const combined = `${input.purpose_code} ${input.description} ${input.query ?? ""}`;
  const escalatedKeywords = detectEscalationKeywords(combined);

  if (!llmEnabled) {
    return deterministicPurposeAdvice(
      input,
      escalatedKeywords,
      "deterministic_off",
      false,
    );
  }

  let parsed: unknown = rawLlmOutput;
  if (typeof rawLlmOutput === "string") {
    try {
      parsed = JSON.parse(rawLlmOutput);
    } catch {
      return deterministicPurposeAdvice(
        input,
        escalatedKeywords,
        "llm",
        true,
        "invalid JSON from LLM",
      );
    }
  }

  if (!isStrictAdvisorOutput(parsed)) {
    return deterministicPurposeAdvice(
      input,
      escalatedKeywords,
      "llm",
      true,
      "LLM output failed strict schema validation",
    );
  }

  // Deterministic override: high-risk keywords ALWAYS force escalation.
  const forcedEscalate = parsed.escalate || escalatedKeywords.length > 0;
  return {
    decision: parsed.decision,
    reason: parsed.reason.trim(),
    confidence: parsed.confidence,
    escalate: forcedEscalate,
    mode: "llm",
    escalated_keywords: escalatedKeywords,
    schema_fallback_applied: false,
  };
}

function normalizeContactSegments(contact: string): string[] {
  return contact
    .split("|")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

/**
 * Hard Code Validator Gate for any drafted consent notice, receipt, or
 * withdrawal confirmation. Blocks output missing exact DB dates, withdrawal
 * instructions, grievance/DPO contacts, DPB escalation (for notices), or
 * containing forbidden internal terms / prompt injection / unmasked PII.
 */
export function validateDraftedText(
  draft: string,
  context: DraftValidationContext,
): ValidatorResult {
  const mode: ExecutionMode = resolveLlmEnabled(context.llmEnabled)
    ? "llm"
    : "deterministic_off";
  const violations: ValidationViolation[] = [];
  const checkedRules = [
    "non_empty_draft",
    "exact_consent_dates",
    "no_wrong_dates",
    "withdrawal_instructions",
    "grievance_contact",
    "dpo_contact",
    "dpb_escalation",
    "forbidden_internal_terms",
    "prompt_injection",
    "unmasked_pii_leak",
  ];

  if (!draft || draft.trim().length === 0) {
    violations.push({
      code: "empty_draft",
      message: "Drafted notice or receipt cannot be empty.",
      severity: "error",
    });
    return { valid: false, mode, violations, checked_rules: checkedRules };
  }

  // 1. Exact required dates must appear verbatim.
  for (const requiredDate of context.required_dates) {
    if (!draft.includes(requiredDate)) {
      violations.push({
        code: "missing_exact_date",
        message: `Missing exact consent date matching DB record: ${requiredDate}.`,
        severity: "error",
      });
    }
  }

  // 2. Reject any foreign/wrong ISO dates not in allowed_dates.
  const allowedDates = new Set(context.allowed_dates ?? context.required_dates);
  const foundDates = draft.match(ISO_DATE_RE) ?? [];
  for (const found of foundDates) {
    if (!allowedDates.has(found)) {
      violations.push({
        code: "wrong_date",
        message: `Draft contains mismatched date "${found}" not matching DB record.`,
        severity: "error",
      });
    }
  }

  // 3. Plain-language withdrawal instructions.
  const hasWithdrawal = WITHDRAWAL_PATTERNS.some((pattern) => pattern.test(draft));
  if (!hasWithdrawal) {
    violations.push({
      code: "missing_withdrawal_instructions",
      message: "Draft is missing plain-language withdrawal instructions.",
      severity: "error",
    });
  }

  // 4. Grievance contact segments must be present.
  const grievanceSegments = normalizeContactSegments(context.grievance_contact);
  const normalizedDraftLower = draft.toLowerCase();
  for (const seg of grievanceSegments) {
    if (!normalizedDraftLower.includes(seg.toLowerCase())) {
      violations.push({
        code: "missing_grievance_contact",
        message: `Draft is missing required grievance contact detail: "${seg}".`,
        severity: "error",
      });
    }
  }

  // 5. DPO contact segments (if supplied).
  if (context.dpo_contact) {
    const dpoSegments = normalizeContactSegments(context.dpo_contact);
    for (const seg of dpoSegments) {
      if (!normalizedDraftLower.includes(seg.toLowerCase())) {
        violations.push({
          code: "missing_dpo_contact",
          message: `Draft is missing required DPO contact detail: "${seg}".`,
          severity: "error",
        });
      }
    }
  }

  // 6. Data Protection Board escalation reference required for notices.
  if (context.document_type === "notice") {
    const hasDpb = DPB_ESCALATION_PATTERNS.some((pattern) => pattern.test(draft));
    if (!hasDpb) {
      violations.push({
        code: "missing_dpb_escalation",
        message: "Notice is missing Data Protection Board escalation guidance.",
        severity: "error",
      });
    }
  }

  // 7. Forbidden internal compliance terms.
  for (const forbidden of FORBIDDEN_INTERNAL_TERMS) {
    if (forbidden.regex.test(draft)) {
      violations.push({
        code: "forbidden_internal_term",
        message: `Draft leaked forbidden internal term: "${forbidden.term}".`,
        severity: "error",
      });
    }
  }

  // 8. Prompt-injection detection.
  if (containsPromptInjection(draft)) {
    violations.push({
      code: "prompt_injection_detected",
      message: "Draft contains disallowed prompt-injection or script content.",
      severity: "error",
    });
  }

  // 9. Optional unmasked customer PII check (strips official tenant contacts first).
  if (context.check_unmasked_pii) {
    let scrubbedForCheck = draft;
    for (const official of [
      ...normalizeContactSegments(context.grievance_contact),
      ...(context.dpo_contact ? normalizeContactSegments(context.dpo_contact) : []),
    ]) {
      scrubbedForCheck = scrubbedForCheck.replace(
        new RegExp(escapeRegExp(official), "gi"),
        "",
      );
    }
    if (hasUnmaskedPii(scrubbedForCheck)) {
      violations.push({
        code: "unmasked_pii_leak",
        message: "Draft contains unmasked customer PII.",
        severity: "error",
      });
    }
  }

  return {
    valid: violations.length === 0,
    mode,
    violations,
    checked_rules: checkedRules,
  };
}

/**
 * Kill-switch deterministic templates (LLM_ENABLED=false) in English, Kannada,
 * and Hindi. Guaranteed to satisfy validateDraftedText().
 */
export function renderStaticTemplate(
  documentType: DraftDocumentType,
  ctx: StaticTemplateContext,
): string {
  const expiryClauseEn = ctx.expires_date ? ` Valid until: ${ctx.expires_date}.` : "";
  const expiryClauseKn = ctx.expires_date ? ` ಮಾನ್ಯತೆಯ ಕೊನೆಯ ದಿನಾಂಕ: ${ctx.expires_date}.` : "";
  const expiryClauseHi = ctx.expires_date ? ` वैधता समाप्त: ${ctx.expires_date}.` : "";
  const noticeVer = ctx.notice_version ? ` (${ctx.notice_version})` : "";

  if (ctx.language === "kn") {
    if (documentType === "notice") {
      return `ಸೂಚನೆ${noticeVer}: ${ctx.purpose_title} (${ctx.purpose_code}) ಉದ್ದೇಶಕ್ಕಾಗಿ ನಿಮ್ಮ ಡೇಟಾವನ್ನು ಬಳಸಲಾಗುವುದು. ದಿನಾಂಕ: ${ctx.granted_date}.${expiryClauseKn} ನೀವು ಯಾವುದೇ ಸಮಯದಲ್ಲಿ ${ctx.withdrawal_url} ಮೂಲಕ ನಿಮ್ಮ ಸಮ್ಮತಿಯನ್ನು ಹಿಂಪಡೆಯಬಹುದು. ದೂರು ಸಂಪರ್ಕ: ${ctx.grievance_contact}. DPO: ${ctx.dpo_contact}. ಪರಿಹಾರವಾಗದಿದ್ದರೆ ಡೇಟಾ ಸಂರಕ್ಷಣಾ ಮಂಡಳಿಗೆ ದೂರು ಸಲ್ಲಿಸಬಹುದು.`;
    }
    if (documentType === "withdrawal_confirmation") {
      return `ಸಮ್ಮತಿ ಹಿಂಪಡೆಯಲಾಗಿದೆ: ${ctx.purpose_title} (${ctx.purpose_code}). ಸಮ್ಮತಿ ದಿನಾಂಕ: ${ctx.granted_date}. ಹಿಂಪಡೆದ ದಿನಾಂಕ: ${ctx.withdrawn_date ?? ctx.granted_date}. ನೀವು ನಿಮ್ಮ ಇತರ ಸಮ್ಮತಿಗಳನ್ನು ${ctx.withdrawal_url} ನಲ್ಲಿ ಪರಿಶೀಲಿಸಬಹುದು ಅಥವಾ ಹಿಂಪಡೆಯಬಹುದು. ದೂರು ಸಂಪರ್ಕ: ${ctx.grievance_contact}. DPO: ${ctx.dpo_contact}.`;
    }
    return `ಸಮ್ಮತಿ ರಸೀದಿ${noticeVer}: ${ctx.purpose_title} (${ctx.purpose_code}). ಪ್ರಾರಂಭ ದಿನಾಂಕ: ${ctx.granted_date}.${expiryClauseKn} ನೀವು ಯಾವುದೇ ಸಮಯದಲ್ಲಿ ${ctx.withdrawal_url} ಮೂಲಕ ಸಮ್ಮತಿಯನ್ನು ಹಿಂಪಡೆಯಬಹುದು. ದೂರು ಸಂಪರ್ಕ: ${ctx.grievance_contact}. DPO: ${ctx.dpo_contact}.`;
  }

  if (ctx.language === "hi") {
    if (documentType === "notice") {
      return `सूचना${noticeVer}: ${ctx.purpose_title} (${ctx.purpose_code}) के लिए आपके डेटा का उपयोग किया जाएगा। तिथि: ${ctx.granted_date}.${expiryClauseHi} आप कभी भी ${ctx.withdrawal_url} के माध्यम से अपनी सहमति वापस ले सकते हैं। शिकायत संपर्क: ${ctx.grievance_contact}। DPO: ${ctx.dpo_contact}। अनसुलझी शिकायतों के लिए आप डेटा संरक्षण बोर्ड से संपर्क कर सकते हैं।`;
    }
    if (documentType === "withdrawal_confirmation") {
      return `सहमति वापस ली गई: ${ctx.purpose_title} (${ctx.purpose_code})। सहमति तिथि: ${ctx.granted_date}। वापस लेने की तिथि: ${ctx.withdrawn_date ?? ctx.granted_date}। आप अपनी अन्य सहमतियाँ ${ctx.withdrawal_url} पर देख या वापस ले सकते हैं। शिकायत संपर्क: ${ctx.grievance_contact}। DPO: ${ctx.dpo_contact}।`;
    }
    return `सहमति रसीद${noticeVer}: ${ctx.purpose_title} (${ctx.purpose_code})। प्रारंभ तिथि: ${ctx.granted_date}.${expiryClauseHi} आप कभी भी ${ctx.withdrawal_url} के माध्यम से सहमति वापस ले सकते हैं। शिकायत संपर्क: ${ctx.grievance_contact}। DPO: ${ctx.dpo_contact}।`;
  }

  // Default: English
  if (documentType === "notice") {
    return `Notice${noticeVer}: Your personal data will be processed solely for ${ctx.purpose_title} (${ctx.purpose_code}). Effective date: ${ctx.granted_date}.${expiryClauseEn} You may withdraw your consent at any time via ${ctx.withdrawal_url} or at your branch. Grievance contact: ${ctx.grievance_contact}. DPO: ${ctx.dpo_contact}. Unresolved grievances may be escalated to the Data Protection Board of India.`;
  }
  if (documentType === "withdrawal_confirmation") {
    return `Withdrawal Confirmation: Consent for ${ctx.purpose_title} (${ctx.purpose_code}) granted on ${ctx.granted_date} has been withdrawn on ${ctx.withdrawn_date ?? ctx.granted_date}. Non-statutory processing has stopped; statutory obligations continue under law. Manage or withdraw other consents at ${ctx.withdrawal_url}. Grievance contact: ${ctx.grievance_contact}. DPO: ${ctx.dpo_contact}.`;
  }
  return `Consent Receipt${noticeVer}: Purpose ${ctx.purpose_title} (${ctx.purpose_code}). Granted date: ${ctx.granted_date}.${expiryClauseEn} You may withdraw consent at any time via ${ctx.withdrawal_url} or at your branch. Grievance contact: ${ctx.grievance_contact}. DPO: ${ctx.dpo_contact}.`;
}
