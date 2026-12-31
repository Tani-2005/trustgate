# PRD & System Architecture: TrustGate

**AI-Assisted DPDP Consent Management Platform (v1.0)**

* **Product Name:** **TrustGate**
* **Target Ecosystem:** Indian Banks, Co-operative Banks, and Core Banking Solution (CBS) Vendors
* **Regulatory Baseline:** Digital Personal Data Protection (DPDP) Act, 2023 & DPDP Rules, 2025 (Consent Manager provisions active as of 13 November 2026; core Data Fiduciary obligations effective **13 May 2027**)
* **UX Constraint:** **Strictly 1–3 screens** for end users and branch officers; complexity lives entirely in the backend engine, exposed through progressive-disclosure drawers and modals.
* **Build Toolchain:** **Antigravity** (contracts, schema, security invariants) → **Replit** (API runtime, queues, mock rails) → **Lovable** (3-screen React UI shell).
* **Core Architectural Law:** **AI drafts and explains; deterministic code decides and enforces.** Every consent check, state transition, validator gate, and audit hash runs reliably with `LLM_ENABLED=false`.

---

## 1. System Architecture

TrustGate is designed as a **multi-tenant, fail-closed policy core** with thin integration adapters so it can run standalone in UAT/pilots or embed into CBS environments (`.NET` / Java / REST / event bus).

```text
+-------------------------------------------------------------------------+
|                   CLIENT & OFFICER UI (Lovable - 3 Screens)             |
|  [1] Customer Consent Hub   [2] Status & Check Console   [3] Ops & Proof|
+------------------------------------+------------------------------------+
                                     | HTTPS + JWT / Tenant Context
                                     v
+-------------------------------------------------------------------------+
|                        TRUSTGATE API GATEWAY (Replit)                   |
|  Auth/RBAC  |  Tenant Scoping  |  Idempotency Keys  |  Rate Limiting    |
+-----+-------------------------+-------------------------+---------------+
      |                         |                         |
      v                         v                         v
+-------------------+   +-------------------+   +-------------------------+
|  Consent Engine   |   | Notice & Channel  |   |   AI & Validator Layer  |
|  - Check API      |   | - Versioned Texts |   |   - PII Masker (Pre-LLM)|
|    (<50ms, cache) |   | - OTP / WA / Print|   |   - Purpose Advisor     |
|  - Fail-Closed    |   | - Proof Capture   |   |   - Notice/Receipt Draft|
|  - Epoch Bump     |   | - CM Webhooks     |   |   - Hard Code Validator |
+---------+---------+   +---------+---------+   +------------+------------+
          |                       |                          |
          +-----------------------+--------------------------+
                                  |
                                  v
+-------------------------------------------------------------------------+
|                 EVENT BUS & ORCHESTRATION (Transactional Outbox)        |
|  consent.granted | consent.withdrawn | erasure.requested | breach.open  |
|  - Notification Retries (Decoupled from consent state)                  |
|  - Two-Stage Processor Acks (ack_received -> erased / held_with_reason) |
|  - SLA Timers (90-day Rights | 72-hour Breach | Retention Jobs)         |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|               DATA & EVIDENCE LAYER (PostgreSQL + RLS)                  |
|  tenant_id isolation | Append-only consent_event & audit_log (SHA-256)  |
+-------------------------------------------------------------------------+
```

### Architectural Invariants

1. **Single Source of Truth:** No external banking module (CBS, LOS, CRM, WhatsApp) stores its own consent boolean. Every module calls `GET /v1/consents/check` before processing.
2. **Fail-Closed Hot Path:** If the Consent Service or Redis/cache layer is unreachable, timed out, or corrupted, consent-dependent actions **must return blocked (`allowed: false`)**. Explicitly mapped statutory obligations (`legal_obligation`) remain verifiable through a separate deterministic rule registry.
3. **Cache Coherence on Withdrawal:** Sub-50ms reads use cache keys structured as `chk:{tenant_id}:{principal_id}:{purpose_code}:{epoch}`. Withdrawing a consent synchronously increments the principal's epoch in the DB/cache inside the same transaction so stale `allowed: true` reads cannot race past revocation.
4. **Decoupled Delivery:** Notification gateway failures (SMS, email, WhatsApp) **never** roll back an active consent. The consent remains `Active (flagged)` while an async worker retries delivery on fallback channels.
5. **Immutable Evidence:** `consent_event` and `audit_log` are `INSERT`-only. Re-consenting an expired record always creates a **new** consent ID (e.g., `C-5007`); expired rows are never mutated back to `Active`.

---

## 2. Strictly 3-Screen UX Specification (Lovable)

All screens bind strictly to server API responses—no client-side compliance calculations, no secondary settings pages, and no raw JSON dumps unless a user opens a `Details` drawer.

### Screen 1: Customer Consent Hub (Main Workspace)

* **Header & Lookup:** Enter/select CIF or Customer ID (e.g., `100234`) displaying masked mobile (`******7019`), preferred language (`English` / `Kannada` / `Hindi`), KYC status pill, and status counts (`Active`, `Pending`, `Expired`, `Withdrawn`).
* **Consent Ledger Table:** Shows Purpose, Status, Valid Dates, Mode (`OTP`, `WhatsApp`, `Print handover`), Notice Version (`v2.1-en`), and Actions (`Withdraw`, `Details`).
  * *One-click Withdraw:* Updates status immediately, emits `consent.withdrawn` + `erasure.requested`, and displays a plain-language banner clarifying **what stopped** vs. **what continues under law**.
* **Notice-Only Strip (Legal Obligations):** Visually separated below the consent table with no Withdraw button: *Account opening & KYC (RBI/PMLA)*, *AML screening & STR reporting*, *Transaction processing*.
* **Initiate New Consent Modal:**
  * Lists bank services flagged as `Consent Required` vs. `Notice Only`.
  * Renders the versioned notice first (data pulled, purpose, retention, withdrawal steps, grievance contact, Data Protection Board escalation).
  * **Unticked Checkbox:** `"I consent to this specific purpose."` (Never pre-checked.)
  * **Channel Selector (Filtered by Policy):**
    * *OTP:* 6-digit code, 5-minute expiry, max 3 attempts.
    * *WhatsApp:* Records customer-originated reply/tap (never staff typing "YES").
    * *Print Handover:* Uploads signed form → sets status to `Pending` until checker approves.
    * *Special Categories:* AEPS biometrics → Print in branch; Minor's savings account → Print + Verifiable Guardian OTP (DPDP Sec. 9 / Rule 10).
* **AI Assist Drawer (Slide-over):** Plain-language consent position summary + Purpose Advisor (`consent_required` / `notice_only`, rationale, confidence score, escalation flag).

### Screen 2: Status, Receipts & Enforcement Console

* **Outcome Card:** Exact state rendering for all 8 lifecycle scenarios (`OTP verified` → `Active`, `Wrong OTP 3x` → `Failed`, `OTP expired` → `Expired`, `WA timeout 24h` → `Failed`, `Print uploaded` → `Pending`, `Officer approved` → `Active`, `Marketing withdrawn` → `Withdrawn`, `SMS gateway down` → `Active (flagged)`).
* **Receipt & Notification Feed:** Previews the validator-approved receipt (purpose, dates, withdrawal link, contact) and channel delivery status/retry queue.
* **Live Check API Bar:** One-click verification buttons (`CREDIT_BUREAU_ENQUIRY`, `MARKETING_WHATSAPP`, `AML_SCREENING`, `CO_LENDING_SHARING`) plus a **Stop / Start Consent Service** toggle to demonstrate real-time fail-closed blocking.

### Screen 3: Ops & Proof Console (Single Tabbed Screen)

* **Tab A — Audit Chain:** Append-only SHA-256 hash-linked log with `Verify audit chain` and a UAT-only `Edit audit row by hand` tamper simulator.
* **Tab B — Erasure, Legal Hold & Rights Queue:** Triggered automatically on withdrawal; supports `Mark erased` vs. `Keep with reason` (PMLA/RBI legal hold), two-stage processor ack status, and 90-day rights/grievance SLA countdowns.
* **Tab C — Breach Response Timer:** Opens a breach case, tracks initial intimation to affected individuals and the Data Protection Board, and runs the 72-hour detailed report countdown (`aware_at + 72h`, honoring `extension_until`) with alerts at 24h / 48h / 60h.
* **Tab D — AI & Validator Evals:** Route selector including `LLM_ENABLED=false` (`deterministic_off` fallback), PII-masking audit counters, and one-click validator rejection tests (`Wrong date`, `Missing withdrawal`, `Leaked STR`, `Prompt-injection trap`).

---

## 3. Core Database Schema (PostgreSQL)

Every table carries `tenant_id` for strict row-level isolation (`vendor → bank → branch`).

* `tenant` (`id`, `vendor_id`, `bank_name`, `dpo_contact`, `grievance_contact`)
* `data_principal` (`id`, `tenant_id`, `cbs_customer_id`, `masked_mobile`, `dob`, `is_minor`, `guardian_id`, `language`, `cache_epoch`)
* `purpose` (`id`, `tenant_id`, `code`, `description`, `legal_basis` [`consent | legal_obligation`], `retention_days`, `legal_hold_rule_id`, `allowed_modes`)
* `notice` (`id`, `tenant_id`, `purpose_id`, `version`, `language`, `content`, `content_hash`, `effective_from`)
* `legal_hold_rule` (`id`, `tenant_id`, `law_ref` [e.g., PMLA 5yr, RBI KYC], `retain_days`)
* `consent` (`id`, `tenant_id`, `principal_id`, `purpose_id`, `notice_id`, `status` [`active | pending | withdrawn | expired | failed`], `channel`, `source` [`direct | consent_manager`], `cm_artefact_ref`, `granted_at`, `withdrawn_at`, `expires_at`, `notification_flagged`)
* `consent_event` (`id`, `tenant_id`, `consent_id`, `event_type`, `ts`, `actor`, `payload_json`) — **Append-Only**
* `erasure_task` (`id`, `tenant_id`, `principal_id`, `consent_id`, `status` [`pending | done | held`], `held_by_rule_id`, `processor_acks_json`)
* `rights_request` (`id`, `tenant_id`, `principal_id`, `type` [`access | correction | erasure | nomination | grievance`], `status`, `received_at`, `due_at`, `closed_at`)
* `breach_case` (`id`, `tenant_id`, `aware_at`, `affected_count`, `board_initial_sent_at`, `board_report_due_at`, `board_report_sent_at`, `extension_until`)
* `audit_log` (`id`, `tenant_id`, `ts`, `actor`, `action`, `entity`, `entity_id`, `prev_hash`, `hash`) — **Append-Only**

*(Database triggers reject `UPDATE` and `DELETE` on `consent_event` and `audit_log`.)*

---

## 4. Core API Contract (`openapi.yaml`)

All `POST` / `PATCH` endpoints require an `Idempotency-Key` header.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/v1/notices/current?purpose=&lang=` | Fetch active versioned notice + `content_hash` |
| `POST` | `/v1/consents` | Record new consent (new ID on renewal), emit `consent.granted` |
| `GET` | `/v1/consents/check?principal=&purpose=` | Hot-path enforcement gate (`< 50 ms`, fail-closed) |
| `POST` | `/v1/consents/{id}/withdraw` | Withdraw consent, bump `cache_epoch`, emit erasure/stop events |
| `POST` | `/v1/consents/{id}/approve` | Officer/checker approves `Pending` print/guardian form |
| `GET` | `/v1/principals/{id}/consents` | Full Screen 1 dashboard payload (consents + notice-only strip) |
| `POST` | `/v1/consent-manager/artefacts` | Inbound Consent Manager webhook (HMAC + timestamp + replay check) |
| `POST` / `PATCH` | `/v1/rights-requests` | Create/update 90-day rights & grievance requests |
| `POST` | `/v1/breaches` | Open breach case and start 72-hour SLA clock |
| `GET` | `/v1/audit/verify` | Verify canonical SHA-256 chain integrity end-to-end |

### Sample Check Response

```json
{
  "allowed": true,
  "basis": "consent",
  "consent_id": "C-5006",
  "notice_version": "v1.4-en",
  "checked_at": "2026-12-31T04:48:00Z"
}
```

For statutory items (`AML_SCREENING`, `KYC`), `basis` returns `"legal_obligation"` with `consent_id: null`.

---

## 5. AI & Deterministic Validator Pipeline

* **Pre-LLM PII Masking:** Regex + entity redactor replaces customer names, mobile numbers, CIFs, and account IDs with typed tokens (`{{CUSTOMER_NAME}}`, `{{MASKED_MOBILE}}`) *before* any prompt leaves the app boundary.
* **Strict Output Schemas:** Purpose Advisor returns validated JSON only (`decision`, `reason`, `confidence`, `escalate`). High-risk keywords (`biometric`, `minor`, `STR`, `co-lending`) force `escalate: true` deterministically regardless of LLM confidence.
* **Hard Code Validator Gate:** Blocks any drafted notice or receipt missing:
  * Exact consent dates matching the DB record
  * Plain-language withdrawal instructions
  * Grievance / DPO contact details
  * Zero leakage of forbidden internal terms (e.g., `"STR"`, `"Suspicious Transaction Report"`)
* **Kill Switch:** Setting `LLM_ENABLED=false` routes summaries, notices, and receipts cleanly to static English/Kannada templates while keeping 100% of compliance gates operational.

---

## 6. Acceptance Criteria (Demo & Automated Verification)

1. **Customer `100234` Seed:** Shows active, pending, expired, and withdrawn consents plus a separate notice-only strip.
2. **Renewal Immutability:** Re-consenting an expired record (`C-5003`) produces a new consent ID (`C-5006`+) without altering `C-5003`.
3. **Failure Handling:** 3 wrong OTPs log failure with no consent created; SMS gateway failure after OTP success leaves consent `Active (flagged)` with retry queued.
4. **Enforcement Check:** Withdrawing `C-5001` flips `MARKETING_WHATSAPP` to `allowed: false`, keeps `AML_SCREENING` at `allowed: true (legal_obligation)`, and creates an erasure/legal-hold task.
5. **Fail-Closed Outage:** Toggling **Stop consent service** blocks all consent-dependent checks.
6. **Tamper Detection:** Editing any single `audit_log` row causes `GET /v1/audit/verify` to fail and identify the broken link.
7. **AI Resilience:** All validator rejection tests pass, PII is masked in traces, and the full flow works with `LLM_ENABLED=false`.

---

## 7. Build Plan Across Your 3 Tools

1. **Antigravity (Phase 1 — Foundation):**
   * Create repo `trustgate`, commit this document as `PRD.md`.
   * Generate `db/schema.sql`, `openapi.yaml`, canonical SHA-256 hash-chain helper (`audit.ts`), PII masker + validator (`validator.ts`), and unit tests first.
2. **Replit (Phase 2 — Backend Runtime & Mock Rails):**
   * Import `trustgate`, implement the API endpoints, cache-epoch invalidation, fail-closed middleware, idempotent outbox worker, mock OTP/WA/SMS failure rails, and seed customer `100234`.
3. **Lovable (Phase 3 — 3-Screen UI):**
   * Connect Lovable to GitHub and prompt it to generate **strictly the 3 screens** in Section 2 bound to `openapi.yaml` types—no client-side compliance flags.
4. **Antigravity (Phase 4 — Hardening):**
   * Review the Lovable PR, enforce DB-level append-only permissions, add tenant-isolation tests, cache-race tests, and `LLM_ENABLED=false` CI checks.
