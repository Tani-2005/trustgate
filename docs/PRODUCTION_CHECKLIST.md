# TrustGate Production Deployment & Compliance Checklist

This checklist separates **engineering controls verified in code/CI** from **organizational / infrastructure sign-offs** required before a live Indian bank or CBS production rollout ahead of **13 May 2027**.

---

## Verified in Repository & CI

- [x] **Multi-tenant RLS & fail-closed DB isolation** (`db/schema.sql`, `db/verify-invariants.sql` under non-superuser `trustgate_app` in CI).
- [x] **Append-only evidence tables** (`consent_event` & `audit_log` reject `UPDATE`, `DELETE`, `TRUNCATE` via privileges + triggers; canonical SHA-256 chain verifier in `src/audit.ts`).
- [x] **Fail-closed hot path** (`GET /v1/consents/check` returns `503 allowed: false` on DB/service outage while statutory `legal_obligation` checks remain deterministic).
- [x] **Startup fail-fast PostgreSQL checks** (`DATABASE_URL` mandatory with TLS `sslmode` in `production`; `SUPERUSER`/`BYPASSRLS` roles rejected on boot).
- [x] **Signed HS256 JWT, RBAC & maker-checker segregation** (`src/auth.ts`; maker cannot approve own pending consent record; `viewer` blocked from mutations).
- [x] **Pre-LLM PII masking & deterministic kill switch** (`LLM_ENABLED=false` CI suite passing end-to-end).
- [x] **UAT boundary isolation** (`DEMO_OTP_CODE`, `/v1/audit/tamper`, and `/v1/admin/service-toggle` blocked with `403 uat_only_endpoint` when `TRUSTGATE_ENV=production`).
- [x] **DPDP lifecycle job primitives** (`runRetentionExpiryJob`, `findMinorToAdultTransitions`, `computeBreachSlaSummary` with parallel CERT-In 6h + DPDP 72h alerts).

---

## Required Before Production Bank / CBS Go-Live (External / Org Sign-Off)

- [ ] **Identity & Transport:** Connect bank SSO/IdP (RS256/JWKS), mTLS termination between CBS/LOS/CRM and TrustGate, and secrets/key rotation via KMS/HSM.
- [ ] **Data Residency & Hosting:** Deploy PostgreSQL 16 + API runtime in an approved India sovereign cloud/on-prem DC with automated backups and DR drill.
- [ ] **Live Consent Manager Integration:** Register with an approved DPDP Consent Manager endpoint (webhook secret rotation, bidirectional revocation SLA monitoring, DLQ alerting).
- [ ] **Scheduled Job Runners:** Wire cron/worker triggers for `runRetentionExpiryJob`, `findMinorToAdultTransitions`, `drainOutbox`, and `retryPendingNotifications`.
- [ ] **Assurance & Legal:** Complete Data Protection Impact Assessment (DPIA), independent VAPT/pen-test, CERT-In incident playbook sign-off, and signed Data Processing Agreements (DPAs) with downstream processors.
- [ ] **Manual Browser Accessibility Pass:** Run keyboard-only focus-trap, `Esc`-to-close, and screen-reader `aria-live` verification across `/`, `/?fixture=1`, `/status`, and `/ops`.
