# TrustGate

[![TrustGate CI](https://github.com/Tani-2005/trustgate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Tani-2005/trustgate/actions/workflows/ci.yml)

**AI-Assisted DPDP Consent Management Platform (v1.0)** — designed for Indian banks, co-operative banks, and CBS vendors against the **DPDP Act, 2023 & DPDP Rules, 2025**.

> **Core Architectural Law:** AI drafts and explains; deterministic code decides and enforces. Every consent check, state transition, validator gate, and audit hash runs reliably with `LLM_ENABLED=false`.

---

## Repository Structure

| Path | Description |
| --- | --- |
| `PRD.md` | Full product requirements, invariants, and architecture |
| `openapi.yaml` | OpenAPI 3.1.0 contract (all mutations require `Idempotency-Key`) |
| `db/schema.sql` | PostgreSQL 16 schema with fail-closed RLS, append-only triggers, renewal immutability, and `cache_epoch` guard |
| `db/seed.sql` | UAT seed for Tenant `bank-001`, Customer `100234` (`C-5001`..`C-5005`), statutory obligations, and authentic SHA-256 notice hashes |
| `db/verify-invariants.sql` | Automated invariant check executed under non-superuser role `trustgate_app` |
| `src/audit.ts` | Canonical SHA-256 hash-chain builder, verifier, and tamper detector |
| `src/validator.ts` | Pre-LLM PII masker, Purpose Advisor guard, hard code validator gate, and static `en`/`kn`/`hi` templates |
| `src/store.ts` | Multi-tenant in-memory store enforcing every DB invariant (default for local UAT & fast tests) |
| `src/pg-store.ts` | PostgreSQL adapter (`withTenantTransaction`, fail-closed checks, atomic withdrawal, chain verification) |
| `src/rails.ts` | Mock OTP (hashed, 5m TTL, max 3 attempts), WhatsApp customer-reply simulator, decoupled SMS retry queue, and Consent Manager HMAC/replay verifier |
| `src/outbox.ts` | Transactional outbox worker, two-stage processor acks, and 90-day / 72-hour SLA calculators |
| `src/job-runner.ts` | Standalone `--once` CronJob/CLI runner (`npm run jobs:run`) for retention expiry, minor-to-adult flags, and CERT-In 6h / DPDP 72h breach SLA summaries |
| `src/api.ts`, `src/server.ts` | Zero-dependency HTTP API server with CORS, fail-closed tenant/JWT auth, idempotency cache, and UAT-only guards |
| `web/` | Strictly 3-screen React + TypeScript + Tailwind console (`/`, `/status`, `/ops`) |
| `sdks/` | Zero-dependency fail-closed CBS client SDKs for `.NET 8+` and `Java 17+` |
| `docs/` | Bank/CBS demo script (`BANK_DEMO_SCRIPT.md`) and production checklist (`PRODUCTION_CHECKLIST.md`) |
| `lovable/` | Integration notes and seed fixture for Lovable handoff |
| `.github/workflows/ci.yml` | CI matrix: `LLM_ENABLED=false`, `LLM_ENABLED=true`, `web` verify/build, and live Postgres 16 invariants |

---

## Quickstart (Local UAT)

### 1. Run Backend Tests

```powershell
# Default (LLM_ENABLED=true)
npm run test:all

# Deterministic-only kill switch
$env:LLM_ENABLED="false"
npm run test:all
```

### 2. Start Backend API (`http://127.0.0.1:8787`)

```powershell
$env:DEMO_OTP_CODE="123456"   # UAT only; never active when TRUSTGATE_ENV=production
$env:LLM_ENABLED="false"      # Optional kill switch verification
npm start
```

### 3. Start 3-Screen Web Console (`http://127.0.0.1:3000`)

```powershell
cd web
npm install
npm run dev -- --port 3000 --host 127.0.0.1
```

- **Screen 1 (`/`):** Customer Consent Hub (`100234`, `Withdraw`, `Approve`, `Renew`, `Details`, `AI Assist`, Notice-Only strip)
- **Screen 2 (`/status`):** Status, Receipts & Enforcement Console (`Active (flagged)`, live `/v1/consents/check` buttons, `Stop / Start consent service`)
- **Screen 3 (`/ops`):** Ops & Proof Console (Audit Chain + tamper simulator, Erasure/Legal Hold & 90-day Rights, 72-hour Breach Timer, collapsible `Dev / UAT AI Evals`)
- **Offline Preview:** Append `?fixture=1` to any route to display synthetic preview data (`FIXTURE MODE`); without it, an unreachable backend always renders **Consent Service Unavailable (Fail-Closed)**.

### 4. Local PostgreSQL 16 Verification (Docker)

```powershell
docker compose up -d
docker exec -i trustgate-postgres psql -U postgres -d trustgate -v ON_ERROR_STOP=1 < db/verify-invariants.sql
```

### 5. Scheduled Lifecycle Jobs (`--once`)

```powershell
npm run jobs:run
# With PostgreSQL (non-superuser trustgate_app):
$env:DATABASE_URL="postgres://trustgate_app:pw@host:5432/trustgate?sslmode=verify-full"
$env:JOB_TENANTS="bank-001"
npm run jobs:run
```

---

## Security & UAT Boundary Notes

For bank and CBS pilot walkthroughs:

- **`DEMO_OTP_CODE`** is honored **only** when `TRUSTGATE_ENV=uat` and ignored unconditionally in `production`.
- **`POST /v1/audit/tamper`** and **`POST /v1/admin/service-toggle`** return `403 uat_only_endpoint` when `TRUSTGATE_ENV=production`.
- **PostgreSQL Runtime Role:** Production deployments must connect via non-superuser role `trustgate_app` (see `db/schema.sql` and `db/verify-invariants.sql`) so `FORCE ROW LEVEL SECURITY` and revoked `UPDATE`/`DELETE`/`TRUNCATE` privileges on `consent_event` and `audit_log` are always enforced.
