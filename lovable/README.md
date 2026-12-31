# Lovable Integration Boundary (Phase 3 — Strictly 3 Screens)

Point Lovable's React UI directly at the running TrustGate API (local `http://localhost:8787` or staging/tunnel URL) using the contracts and types in this repository:

- **OpenAPI Spec:** `../openapi.yaml`
- **TypeScript Types:** `../src/types.ts`
- **Seed Fixture (Customer `100234`):** `./fixtures/customer-100234.json`

## Required Headers on Every API Call

- `X-Tenant-Id: bank-001` (or Bearer JWT with `tenant_id` claim)
- `Idempotency-Key: <uuid>` on **every** `POST` and `PATCH` request

## CORS

`CORS_ORIGIN` defaults to `*` for local development. Set it to your exact Lovable preview/production origin (comma-separated) before staging.

## Strictly 3 Screens (Bind to Server Responses Only)

1. **Customer Consent Hub:** `GET /v1/principals/100234/consents`, `GET /v1/notices/current`, `POST /v1/consents`, `POST /v1/consents/{id}/withdraw`, `POST /v1/ai/assist`
2. **Status, Receipts & Enforcement Console:** `POST /v1/consents/{id}/otp/verify`, `POST /v1/consents/{id}/approve`, `GET /v1/notifications`, `GET /v1/consents/check`, `POST /v1/admin/service-toggle`
3. **Ops & Proof Console (Single Tabbed Screen):**
   - Tab A — Audit Chain: `GET /v1/audit`, `GET /v1/audit/verify`, `POST /v1/audit/tamper`
   - Tab B — Erasure & Rights Queue: `GET /v1/erasure-tasks`, `PATCH /v1/erasure-tasks/{id}`, `GET/POST/PATCH /v1/rights-requests`
   - Tab C — Breach Response Timer: `GET/POST/PATCH /v1/breaches`
   - Tab D — AI & Validator Evals: `POST /v1/ai/evals`

Do **not** compute compliance flags, consent eligibility, or SLA deadlines on the client.
