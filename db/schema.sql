-- =============================================================================
-- TrustGate DPDP Consent Management Platform (v1.0)
-- PostgreSQL Schema (Phase 1 Foundation)
--
-- Security & Compliance Invariants:
--   1. Multi-tenant isolation via tenant_id + composite foreign keys +
--      Row-Level Security (ENABLE + FORCE) failing closed when app.tenant_id
--      is unset or empty.
--   2. Append-only evidence tables (consent_event, audit_log) protected by
--      triggers blocking UPDATE, DELETE, and TRUNCATE.
--   3. Renewal immutability: expired, withdrawn, and failed consent rows can
--      never transition back to active/pending; re-consent inserts a new row
--      referencing supersedes_consent_id.
--   4. At most one active consent per (tenant_id, principal_id, purpose_id).
--   5. Strictly linear SHA-256 hash chain per tenant on audit_log
--      (UNIQUE (tenant_id, prev_hash) + hex digest checks).
--   6. Explicit legal basis separation (consent | legal_obligation) and
--      legal-hold tracking with PMLA/RBI reference requirements.
--   7. PostgreSQL 13+ compatible (uses built-in gen_random_uuid()).
-- =============================================================================

BEGIN;

-- -----------------------------------------------------------------------------
-- Helper functions & triggers
-- -----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tg_current_tenant_id()
RETURNS TEXT
LANGUAGE sql
STABLE
AS $$
  SELECT NULLIF(current_setting('app.tenant_id', true), '');
$$;

CREATE OR REPLACE FUNCTION tg_set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION tg_reject_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION
    'Table %.% is append-only; % operations are prohibited by TrustGate invariant.',
    TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
    USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE OR REPLACE FUNCTION tg_enforce_consent_state_machine()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  -- Core identity & provenance fields are immutable after insert.
  IF NEW.id <> OLD.id
     OR NEW.tenant_id <> OLD.tenant_id
     OR NEW.principal_id <> OLD.principal_id
     OR NEW.purpose_id <> OLD.purpose_id
     OR NEW.notice_id <> OLD.notice_id
     OR NEW.channel <> OLD.channel
     OR NEW.source <> OLD.source
     OR NEW.supersedes_consent_id IS DISTINCT FROM OLD.supersedes_consent_id
  THEN
    RAISE EXCEPTION
      'Immutable consent identity/provenance columns cannot be modified on consent %.',
      OLD.id
      USING ERRCODE = 'check_violation';
  END IF;

  IF NEW.status <> OLD.status THEN
    IF OLD.status IN ('expired', 'withdrawn', 'failed') THEN
      RAISE EXCEPTION
        'Terminal consent % (status=%) cannot transition to %. Create a new consent row instead.',
        OLD.id, OLD.status, NEW.status
        USING ERRCODE = 'check_violation';
    END IF;

    IF OLD.status = 'active' AND NEW.status NOT IN ('withdrawn', 'expired') THEN
      RAISE EXCEPTION
        'Invalid consent transition on %: active -> %.',
        OLD.id, NEW.status
        USING ERRCODE = 'check_violation';
    END IF;

    IF OLD.status = 'pending' AND NEW.status NOT IN ('active', 'withdrawn', 'expired', 'failed') THEN
      RAISE EXCEPTION
        'Invalid consent transition on %: pending -> %.',
        OLD.id, NEW.status
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;

  IF NEW.status = 'withdrawn' AND NEW.withdrawn_at IS NULL THEN
    NEW.withdrawn_at := now();
  END IF;

  IF NEW.status = 'active' AND NEW.granted_at IS NULL THEN
    NEW.granted_at := now();
  END IF;

  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION tg_enforce_consent_epoch_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.cache_epoch < OLD.cache_epoch THEN
    RAISE EXCEPTION
      'cache_epoch for principal % cannot decrease (% -> %).',
      OLD.id, OLD.cache_epoch, NEW.cache_epoch
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

-- -----------------------------------------------------------------------------
-- 1. tenant (vendor -> bank -> branch scope root)
-- -----------------------------------------------------------------------------

CREATE TABLE tenant (
  id                TEXT PRIMARY KEY,
  vendor_id         TEXT NOT NULL,
  bank_name         TEXT NOT NULL,
  branch_code       TEXT,
  dpo_contact       TEXT NOT NULL,
  grievance_contact TEXT NOT NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- -----------------------------------------------------------------------------
-- 2. data_principal
-- -----------------------------------------------------------------------------

CREATE TABLE data_principal (
  id              TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id       TEXT NOT NULL REFERENCES tenant(id),
  cbs_customer_id TEXT NOT NULL,
  masked_mobile   TEXT NOT NULL,
  dob             DATE,
  is_minor        BOOLEAN NOT NULL DEFAULT false,
  guardian_id     TEXT,
  kyc_status      TEXT NOT NULL DEFAULT 'verified'
                  CHECK (kyc_status IN ('verified', 'pending', 'expired', 'restricted')),
  language        TEXT NOT NULL DEFAULT 'en'
                  CHECK (language IN ('en', 'kn', 'hi')),
  cache_epoch     BIGINT NOT NULL DEFAULT 1 CHECK (cache_epoch >= 1),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, cbs_customer_id),
  CONSTRAINT fk_principal_guardian_same_tenant
    FOREIGN KEY (tenant_id, guardian_id)
    REFERENCES data_principal(tenant_id, id),
  CONSTRAINT ck_principal_not_self_guardian
    CHECK (guardian_id IS NULL OR guardian_id <> id)
);

CREATE TRIGGER tr_data_principal_epoch_guard
  BEFORE UPDATE ON data_principal
  FOR EACH ROW EXECUTE FUNCTION tg_enforce_consent_epoch_guard();

-- -----------------------------------------------------------------------------
-- 3. legal_hold_rule (statutory retention: e.g., PMLA 5yr, RBI KYC)
-- -----------------------------------------------------------------------------

CREATE TABLE legal_hold_rule (
  id          TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id   TEXT NOT NULL REFERENCES tenant(id),
  law_ref     TEXT NOT NULL,
  description TEXT NOT NULL,
  retain_days INTEGER NOT NULL CHECK (retain_days > 0),
  active      BOOLEAN NOT NULL DEFAULT true,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, law_ref)
);

-- -----------------------------------------------------------------------------
-- 4. purpose
-- -----------------------------------------------------------------------------

CREATE TABLE purpose (
  id                 TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id          TEXT NOT NULL REFERENCES tenant(id),
  code               TEXT NOT NULL,
  title              TEXT NOT NULL,
  description        TEXT NOT NULL,
  legal_basis        TEXT NOT NULL CHECK (legal_basis IN ('consent', 'legal_obligation')),
  retention_days     INTEGER NOT NULL CHECK (retention_days > 0),
  legal_hold_rule_id TEXT,
  allowed_modes      TEXT[] NOT NULL DEFAULT ARRAY['otp', 'whatsapp', 'print_handover']::TEXT[],
  special_category   TEXT NOT NULL DEFAULT 'none'
                     CHECK (special_category IN ('none', 'biometric_aeps', 'minor_account', 'co_lending')),
  active             BOOLEAN NOT NULL DEFAULT true,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, code),
  CONSTRAINT fk_purpose_legal_hold_same_tenant
    FOREIGN KEY (tenant_id, legal_hold_rule_id)
    REFERENCES legal_hold_rule(tenant_id, id),
  CONSTRAINT ck_purpose_allowed_modes_nonempty
    CHECK (array_length(allowed_modes, 1) >= 1)
);

-- -----------------------------------------------------------------------------
-- 5. notice (versioned, content-hashed)
-- -----------------------------------------------------------------------------

CREATE TABLE notice (
  id             TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id      TEXT NOT NULL REFERENCES tenant(id),
  purpose_id     TEXT NOT NULL,
  version        TEXT NOT NULL,
  language       TEXT NOT NULL CHECK (language IN ('en', 'kn', 'hi')),
  content        TEXT NOT NULL,
  content_hash   TEXT NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  effective_from TIMESTAMPTZ NOT NULL,
  superseded_at  TIMESTAMPTZ,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, purpose_id, version, language),
  CONSTRAINT fk_notice_purpose_same_tenant
    FOREIGN KEY (tenant_id, purpose_id)
    REFERENCES purpose(tenant_id, id)
);

-- -----------------------------------------------------------------------------
-- 6. consent
-- -----------------------------------------------------------------------------

CREATE TABLE consent (
  id                    TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id             TEXT NOT NULL REFERENCES tenant(id),
  principal_id          TEXT NOT NULL,
  purpose_id            TEXT NOT NULL,
  notice_id             TEXT NOT NULL,
  status                TEXT NOT NULL
                        CHECK (status IN ('active', 'pending', 'withdrawn', 'expired', 'failed')),
  channel               TEXT NOT NULL
                        CHECK (channel IN ('otp', 'whatsapp', 'print_handover', 'print_guardian_otp', 'consent_manager')),
  source                TEXT NOT NULL DEFAULT 'direct'
                        CHECK (source IN ('direct', 'consent_manager')),
  cm_artefact_ref       TEXT,
  supersedes_consent_id TEXT,
  granted_at            TIMESTAMPTZ,
  withdrawn_at          TIMESTAMPTZ,
  expires_at            TIMESTAMPTZ,
  notification_flagged  BOOLEAN NOT NULL DEFAULT false,
  proof_ref             TEXT,
  approved_by           TEXT,
  approved_at           TIMESTAMPTZ,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CONSTRAINT fk_consent_principal_same_tenant
    FOREIGN KEY (tenant_id, principal_id)
    REFERENCES data_principal(tenant_id, id),
  CONSTRAINT fk_consent_purpose_same_tenant
    FOREIGN KEY (tenant_id, purpose_id)
    REFERENCES purpose(tenant_id, id),
  CONSTRAINT fk_consent_notice_same_tenant
    FOREIGN KEY (tenant_id, notice_id)
    REFERENCES notice(tenant_id, id),
  CONSTRAINT fk_consent_supersedes_same_tenant
    FOREIGN KEY (tenant_id, supersedes_consent_id)
    REFERENCES consent(tenant_id, id),
  CONSTRAINT ck_consent_cm_ref_required
    CHECK (source <> 'consent_manager' OR cm_artefact_ref IS NOT NULL),
  CONSTRAINT ck_consent_expiry_after_grant
    CHECK (granted_at IS NULL OR expires_at IS NULL OR expires_at > granted_at),
  CONSTRAINT ck_consent_active_has_grant
    CHECK (status <> 'active' OR granted_at IS NOT NULL),
  CONSTRAINT ck_consent_withdrawn_has_ts
    CHECK (status <> 'withdrawn' OR withdrawn_at IS NOT NULL)
);

-- Enforce at most one active consent per (tenant, principal, purpose).
CREATE UNIQUE INDEX uq_consent_one_active
  ON consent (tenant_id, principal_id, purpose_id)
  WHERE status = 'active';

CREATE INDEX idx_consent_check_hot_path
  ON consent (tenant_id, principal_id, purpose_id, status, expires_at);

CREATE INDEX idx_consent_principal_status
  ON consent (tenant_id, principal_id, status, created_at DESC);

CREATE TRIGGER tr_consent_state_machine
  BEFORE UPDATE ON consent
  FOR EACH ROW EXECUTE FUNCTION tg_enforce_consent_state_machine();

-- -----------------------------------------------------------------------------
-- 7. consent_event (APPEND-ONLY)
-- -----------------------------------------------------------------------------

CREATE TABLE consent_event (
  id              TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id       TEXT NOT NULL REFERENCES tenant(id),
  consent_id      TEXT NOT NULL,
  event_type      TEXT NOT NULL,
  ts              TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor           TEXT NOT NULL,
  payload_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
  idempotency_key TEXT,
  UNIQUE (tenant_id, id),
  CONSTRAINT fk_consent_event_consent_same_tenant
    FOREIGN KEY (tenant_id, consent_id)
    REFERENCES consent(tenant_id, id)
);

CREATE INDEX idx_consent_event_consent_ts
  ON consent_event (tenant_id, consent_id, ts ASC);

CREATE TRIGGER tr_consent_event_no_update_delete
  BEFORE UPDATE OR DELETE ON consent_event
  FOR EACH ROW EXECUTE FUNCTION tg_reject_mutation();

CREATE TRIGGER tr_consent_event_no_truncate
  BEFORE TRUNCATE ON consent_event
  FOR EACH STATEMENT EXECUTE FUNCTION tg_reject_mutation();

-- -----------------------------------------------------------------------------
-- 8. erasure_task (two-stage processor acks + legal holds)
-- -----------------------------------------------------------------------------

CREATE TABLE erasure_task (
  id                  TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id           TEXT NOT NULL REFERENCES tenant(id),
  principal_id        TEXT NOT NULL,
  consent_id          TEXT NOT NULL,
  status              TEXT NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending', 'done', 'held')),
  held_by_rule_id     TEXT,
  hold_reason         TEXT,
  processor_acks_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at        TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  CONSTRAINT fk_erasure_principal_same_tenant
    FOREIGN KEY (tenant_id, principal_id)
    REFERENCES data_principal(tenant_id, id),
  CONSTRAINT fk_erasure_consent_same_tenant
    FOREIGN KEY (tenant_id, consent_id)
    REFERENCES consent(tenant_id, id),
  CONSTRAINT fk_erasure_hold_rule_same_tenant
    FOREIGN KEY (tenant_id, held_by_rule_id)
    REFERENCES legal_hold_rule(tenant_id, id),
  CONSTRAINT ck_erasure_held_requires_reason
    CHECK (
      status <> 'held'
      OR (held_by_rule_id IS NOT NULL AND length(btrim(COALESCE(hold_reason, ''))) > 0)
    ),
  CONSTRAINT ck_erasure_done_has_completed_at
    CHECK (status <> 'done' OR completed_at IS NOT NULL)
);

CREATE INDEX idx_erasure_task_queue
  ON erasure_task (tenant_id, status, created_at ASC);

CREATE TRIGGER tr_erasure_task_updated_at
  BEFORE UPDATE ON erasure_task
  FOR EACH ROW EXECUTE FUNCTION tg_set_updated_at();

-- -----------------------------------------------------------------------------
-- 9. rights_request (90-day DPDP rights & grievance SLA)
-- -----------------------------------------------------------------------------

CREATE TABLE rights_request (
  id              TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id       TEXT NOT NULL REFERENCES tenant(id),
  principal_id    TEXT NOT NULL,
  type            TEXT NOT NULL
                  CHECK (type IN ('access', 'correction', 'erasure', 'nomination', 'grievance')),
  status          TEXT NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open', 'in_progress', 'resolved', 'rejected')),
  summary         TEXT NOT NULL,
  received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  due_at          TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '90 days'),
  closed_at       TIMESTAMPTZ,
  resolution_note TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CONSTRAINT fk_rights_principal_same_tenant
    FOREIGN KEY (tenant_id, principal_id)
    REFERENCES data_principal(tenant_id, id),
  CONSTRAINT ck_rights_due_after_received
    CHECK (due_at >= received_at),
  CONSTRAINT ck_rights_closed_consistency
    CHECK (
      (status IN ('resolved', 'rejected') AND closed_at IS NOT NULL)
      OR (status IN ('open', 'in_progress') AND closed_at IS NULL)
    )
);

CREATE INDEX idx_rights_request_sla
  ON rights_request (tenant_id, status, due_at ASC);

CREATE TRIGGER tr_rights_request_updated_at
  BEFORE UPDATE ON rights_request
  FOR EACH ROW EXECUTE FUNCTION tg_set_updated_at();

-- -----------------------------------------------------------------------------
-- 10. breach_case (72-hour detailed Board report SLA + extension support)
-- -----------------------------------------------------------------------------

CREATE TABLE breach_case (
  id                       TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id                TEXT NOT NULL REFERENCES tenant(id),
  title                    TEXT NOT NULL,
  severity                 TEXT NOT NULL DEFAULT 'high'
                           CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  aware_at                 TIMESTAMPTZ NOT NULL,
  affected_count           INTEGER NOT NULL CHECK (affected_count >= 0),
  board_initial_sent_at    TIMESTAMPTZ,
  individuals_intimated_at TIMESTAMPTZ,
  board_report_due_at      TIMESTAMPTZ NOT NULL,
  board_report_sent_at     TIMESTAMPTZ,
  extension_until          TIMESTAMPTZ,
  status                   TEXT NOT NULL DEFAULT 'open'
                           CHECK (status IN ('open', 'contained', 'reported', 'closed')),
  summary                  TEXT NOT NULL DEFAULT '',
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CONSTRAINT ck_breach_due_min_72h
    CHECK (board_report_due_at >= aware_at + interval '72 hours'),
  CONSTRAINT ck_breach_extension_after_due
    CHECK (extension_until IS NULL OR extension_until >= board_report_due_at)
);

CREATE INDEX idx_breach_case_sla
  ON breach_case (tenant_id, status, board_report_due_at ASC);

CREATE TRIGGER tr_breach_case_updated_at
  BEFORE UPDATE ON breach_case
  FOR EACH ROW EXECUTE FUNCTION tg_set_updated_at();

-- -----------------------------------------------------------------------------
-- 11. audit_log (APPEND-ONLY SHA-256 hash chain)
-- -----------------------------------------------------------------------------

CREATE TABLE audit_log (
  seq           BIGSERIAL NOT NULL,
  id            TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id     TEXT NOT NULL REFERENCES tenant(id),
  ts            TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor         TEXT NOT NULL,
  action        TEXT NOT NULL,
  entity        TEXT NOT NULL,
  entity_id     TEXT NOT NULL,
  metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  prev_hash     TEXT NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
  hash          TEXT NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
  UNIQUE (tenant_id, seq),
  UNIQUE (tenant_id, prev_hash)
);

CREATE INDEX idx_audit_log_tenant_seq
  ON audit_log (tenant_id, seq ASC);

CREATE TRIGGER tr_audit_log_no_update_delete
  BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION tg_reject_mutation();

CREATE TRIGGER tr_audit_log_no_truncate
  BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION tg_reject_mutation();

-- -----------------------------------------------------------------------------
-- Runtime Support Tables (Transactional Outbox, Idempotency, OTP, Replay, Notify)
-- -----------------------------------------------------------------------------

CREATE TABLE outbox_event (
  id              TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id       TEXT NOT NULL REFERENCES tenant(id),
  topic           TEXT NOT NULL,
  aggregate_type  TEXT NOT NULL,
  aggregate_id    TEXT NOT NULL,
  payload_json    JSONB NOT NULL,
  status          TEXT NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending', 'processing', 'published', 'retry', 'dead_letter')),
  attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_error      TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  published_at    TIMESTAMPTZ
);

CREATE INDEX idx_outbox_dispatch
  ON outbox_event (status, next_attempt_at ASC)
  WHERE status IN ('pending', 'retry');

CREATE TABLE idempotency_key (
  tenant_id     TEXT NOT NULL REFERENCES tenant(id),
  key           TEXT NOT NULL,
  method        TEXT NOT NULL,
  path          TEXT NOT NULL,
  request_hash  TEXT NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  status_code   INTEGER NOT NULL,
  response_json JSONB NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at    TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '24 hours'),
  PRIMARY KEY (tenant_id, key)
);

CREATE TABLE cm_replay_guard (
  tenant_id             TEXT NOT NULL REFERENCES tenant(id),
  nonce_or_artefact_id  TEXT NOT NULL,
  received_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, nonce_or_artefact_id)
);

CREATE TABLE otp_challenge (
  id           TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id    TEXT NOT NULL REFERENCES tenant(id),
  principal_id TEXT NOT NULL,
  purpose_id   TEXT NOT NULL,
  notice_id    TEXT NOT NULL,
  channel      TEXT NOT NULL CHECK (channel IN ('otp', 'print_guardian_otp')),
  code_hash    TEXT NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
  attempts     INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 5),
  expires_at   TIMESTAMPTZ NOT NULL,
  status       TEXT NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending', 'verified', 'failed', 'expired')),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT fk_otp_principal_same_tenant
    FOREIGN KEY (tenant_id, principal_id)
    REFERENCES data_principal(tenant_id, id),
  CONSTRAINT fk_otp_purpose_same_tenant
    FOREIGN KEY (tenant_id, purpose_id)
    REFERENCES purpose(tenant_id, id),
  CONSTRAINT fk_otp_notice_same_tenant
    FOREIGN KEY (tenant_id, notice_id)
    REFERENCES notice(tenant_id, id)
);

CREATE TABLE notification_delivery (
  id           TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id    TEXT NOT NULL REFERENCES tenant(id),
  consent_id   TEXT NOT NULL,
  channel      TEXT NOT NULL CHECK (channel IN ('sms', 'email', 'whatsapp', 'print')),
  status       TEXT NOT NULL DEFAULT 'queued'
               CHECK (status IN ('queued', 'sent', 'failed', 'retrying')),
  attempts     INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  last_error   TEXT,
  receipt_text TEXT NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT fk_notification_consent_same_tenant
    FOREIGN KEY (tenant_id, consent_id)
    REFERENCES consent(tenant_id, id)
);

CREATE TRIGGER tr_notification_delivery_updated_at
  BEFORE UPDATE ON notification_delivery
  FOR EACH ROW EXECUTE FUNCTION tg_set_updated_at();

-- -----------------------------------------------------------------------------
-- Row-Level Security (FAIL-CLOSED when app.tenant_id is unset or empty)
-- -----------------------------------------------------------------------------

ALTER TABLE tenant ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_tenant ON tenant
  USING (id = tg_current_tenant_id())
  WITH CHECK (id = tg_current_tenant_id());

DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'data_principal',
    'legal_hold_rule',
    'purpose',
    'notice',
    'consent',
    'consent_event',
    'erasure_task',
    'rights_request',
    'breach_case',
    'audit_log',
    'outbox_event',
    'idempotency_key',
    'cm_replay_guard',
    'otp_challenge',
    'notification_delivery'
  ]
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
    EXECUTE format(
      'CREATE POLICY %I ON %I USING (tenant_id = tg_current_tenant_id()) WITH CHECK (tenant_id = tg_current_tenant_id());',
      'tenant_isolation_' || tbl,
      tbl
    );
  END LOOP;
END $$;

-- -----------------------------------------------------------------------------
-- Phase 4 Hardening Reference (Least-Privilege Runtime DB Role)
-- Apply in production/UAT provisioning script:
--
--   CREATE ROLE trustgate_app LOGIN NOINHERIT;
--   GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO trustgate_app;
--   REVOKE UPDATE, DELETE, TRUNCATE ON consent_event, audit_log FROM trustgate_app;
--   GRANT USAGE, SELECT ON SEQUENCE audit_log_seq_seq TO trustgate_app;
--
-- Note: Screen 3's "Edit audit row by hand" UAT tamper simulator MUST operate
-- exclusively on a separate UAT sandbox/demo copy or behind an explicit
-- non-production feature flag, never by granting UPDATE/DELETE to trustgate_app.
-- -----------------------------------------------------------------------------

COMMIT;
