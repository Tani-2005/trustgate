# TrustGate — 60-Second Bank / CBS Demo Script

Use this script for live walkthroughs with banking compliance, IT, and CBS vendor teams.

## Setup (2 Terminals)

```powershell
# Terminal 1 — Backend API (UAT mode, deterministic kill switch optional)
$env:DEMO_OTP_CODE="123456"
$env:LLM_ENABLED="false"
npm start

# Terminal 2 — 3-Screen Web Console
cd web
npm run dev -- --port 3000 --host 127.0.0.1
```

Open `http://127.0.0.1:3000/` *(append `?fixture=1` only for offline preview without a backend)*.

---

## Walkthrough (60 Seconds)

1. **Notice Separation (0:00–0:15) — `/` Customer Consent Hub**
   - Show CIF `100234` (`Active`, `Pending`, `Expired`, `Withdrawn`, `Active (flagged)`).
   - Point out the separate **Notice-Only** strip below (`ACCOUNT_KYC`, `AML_SCREENING`, `TXN_PROCESSING`) — no Withdraw button.
   - Click `Details` on `C-5001` to show versioned notice text and SHA-256 `content_hash`.

2. **Enforcement & Fail-Closed Outage (0:15–0:30) — `/status` Status & Check**
   - Point out the amber `Active (flagged)` outcome card (*"Consent active. Notification failed, retry queued."*).
   - Click `MARKETING_WHATSAPP` (`allowed: true`) and `AML_SCREENING` (`allowed: true, basis: legal_obligation`).
   - Click **Stop consent service** → top bar flips to `Stopped — Fail Closed`; re-click `MARKETING_WHATSAPP` (`HTTP 503, allowed: false`) while `AML_SCREENING` stays `allowed: true`. Click **Start consent service**.

3. **Withdrawal, Erasure & Audit Proof (0:30–0:45) — `/` → `/ops`**
   - On `/`, click `Withdraw` on `C-5001`; show the inline **What stopped vs. What continues under law** banner and `cache_epoch` bump.
   - On `/ops`, check **Tab B** (erasure task created + `ack_received` processor badge; click `Keep with reason` for PMLA 5yr hold).
   - On **Tab A**, click **Verify audit chain** (`VERIFIED`), then **Simulate row tamper (UAT)** (`BROKEN` with exact `broken_id`).

4. **AI Resilience & UAT Boundary (0:45–1:00) — `/ops` Dev / UAT AI Evals**
   - Confirm the footer reads `LLM: deterministic_off` — every core flow ran with `LLM_ENABLED=false`.
   - Open `Dev / UAT AI Evals` and click `Wrong date`, `Missing withdrawal`, `Leaked STR`, and `Prompt-injection trap` (all deterministically rejected).

---

## `TRUSTGATE_ENV=uat` vs `production` Boundary

| Capability | `TRUSTGATE_ENV=uat` | `TRUSTGATE_ENV=production` |
| --- | --- | --- |
| `DEMO_OTP_CODE` | Honored when 6 digits | Ignored unconditionally |
| `POST /v1/audit/tamper` | Allowed (sandbox copy only) | Blocked (`403 uat_only_endpoint`) |
| `POST /v1/admin/service-toggle` | Allowed (fail-closed demo) | Blocked (`403 uat_only_endpoint`) |
| `DATABASE_URL` + TLS | Optional (defaults to in-memory) | Mandatory fail-fast (`sslmode=require|verify-ca|verify-full`) |
| PostgreSQL Role | Non-superuser recommended | Non-superuser `trustgate_app` enforced on boot |
