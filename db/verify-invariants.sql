-- =============================================================================
-- TrustGate PostgreSQL Invariant Verification Script
-- Run after db/schema.sql and db/seed.sql (used locally & in GitHub Actions CI).
-- Executes RLS and privilege checks under non-superuser role `trustgate_app`
-- because PostgreSQL superusers bypass FORCE ROW LEVEL SECURITY.
-- =============================================================================

\set ON_ERROR_STOP on

-- Ensure least-privilege runtime role exists (Phase 4 hardening baseline).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustgate_app') THEN
    CREATE ROLE trustgate_app LOGIN NOINHERIT;
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO trustgate_app;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO trustgate_app;
REVOKE UPDATE, DELETE, TRUNCATE ON consent_event, audit_log FROM trustgate_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO trustgate_app;

SET ROLE trustgate_app;

-- 1. Fail-closed RLS: unset tenant_id must return zero rows.
RESET app.tenant_id;
DO $$
DECLARE
  cnt INTEGER;
BEGIN
  SELECT count(*) INTO cnt FROM consent;
  IF cnt <> 0 THEN
    RAISE EXCEPTION 'FAIL-CLOSED RLS BROKEN: expected 0 rows without app.tenant_id, got %', cnt;
  END IF;
END $$;

-- 2. Tenant-scoped reads for bank-001 (Customer 100234 seed).
SELECT set_config('app.tenant_id', 'bank-001', false);
DO $$
DECLARE
  c_cnt INTEGER;
  p_cnt INTEGER;
BEGIN
  SELECT count(*) INTO c_cnt FROM consent WHERE principal_id = 'prin-100234';
  IF c_cnt <> 5 THEN
    RAISE EXCEPTION 'SEED MISMATCH: expected 5 consents for prin-100234, got %', c_cnt;
  END IF;

  SELECT count(*) INTO p_cnt FROM purpose WHERE legal_basis = 'legal_obligation';
  IF p_cnt < 3 THEN
    RAISE EXCEPTION 'SEED MISMATCH: expected >=3 legal_obligation purposes, got %', p_cnt;
  END IF;
END $$;

-- 3. Cross-tenant isolation check: bank-002 sees zero bank-001 rows.
SELECT set_config('app.tenant_id', 'bank-002', false);
DO $$
DECLARE
  cnt INTEGER;
BEGIN
  SELECT count(*) INTO cnt FROM consent WHERE tenant_id = 'bank-001';
  IF cnt <> 0 THEN
    RAISE EXCEPTION 'TENANT ISOLATION BROKEN: bank-002 saw % bank-001 consents', cnt;
  END IF;
END $$;

-- 4. Append-only enforcement (privileges + triggers) on consent_event & audit_log.
SELECT set_config('app.tenant_id', 'bank-001', false);

INSERT INTO consent_event (id, tenant_id, consent_id, event_type, actor, payload_json)
VALUES ('ce-ci-1', 'bank-001', 'C-5001', 'consent.ci_test', 'ci', '{}'::jsonb);

INSERT INTO audit_log (id, tenant_id, actor, action, entity, entity_id, metadata_json, prev_hash, hash)
VALUES (
  'aud-ci-1', 'bank-001', 'ci', 'ci.verify', 'system', 'ci', '{}'::jsonb,
  repeat('0', 64), repeat('a', 64)
);

DO $$
BEGIN
  BEGIN
    UPDATE consent_event SET event_type = 'tampered' WHERE id = 'ce-ci-1';
    RAISE EXCEPTION 'APPEND-ONLY BROKEN: UPDATE on consent_event succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;

  BEGIN
    DELETE FROM consent_event WHERE id = 'ce-ci-1';
    RAISE EXCEPTION 'APPEND-ONLY BROKEN: DELETE on consent_event succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;

  BEGIN
    UPDATE audit_log SET action = 'tampered' WHERE id = 'aud-ci-1';
    RAISE EXCEPTION 'APPEND-ONLY BROKEN: UPDATE on audit_log succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;

  BEGIN
    DELETE FROM audit_log WHERE id = 'aud-ci-1';
    RAISE EXCEPTION 'APPEND-ONLY BROKEN: DELETE on audit_log succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END $$;

-- 5. Renewal immutability: expired C-5003 cannot mutate back to active.
DO $$
BEGIN
  BEGIN
    UPDATE consent SET status = 'active' WHERE id = 'C-5003';
    RAISE EXCEPTION 'STATE MACHINE BROKEN: expired C-5003 mutated to active';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
END $$;

-- 6. Renewing C-5003 into new row C-5006 succeeds without colliding with uq_consent_one_active.
INSERT INTO consent (
  id, tenant_id, principal_id, purpose_id, notice_id, status, channel, source,
  supersedes_consent_id, granted_at, expires_at
)
VALUES (
  'C-5006', 'bank-001', 'prin-100234', 'pur-cb', 'not-cb-v14-en', 'active', 'otp', 'direct',
  'C-5003', '2026-12-31T05:00:00Z', '2027-06-30T05:00:00Z'
);

-- 7. Duplicate active consent for same (tenant, principal, purpose) must fail.
DO $$
BEGIN
  BEGIN
    INSERT INTO consent (
      id, tenant_id, principal_id, purpose_id, notice_id, status, channel, source, granted_at
    )
    VALUES (
      'C-5007', 'bank-001', 'prin-100234', 'pur-cb', 'not-cb-v14-en', 'active', 'otp', 'direct',
      '2026-12-31T05:05:00Z'
    );
    RAISE EXCEPTION 'UNIQUE ACTIVE INDEX BROKEN: duplicate active consent succeeded';
  EXCEPTION WHEN unique_violation THEN
    NULL;
  END;
END $$;

-- 8. Monotonic cache_epoch guard rejects decrement.
DO $$
BEGIN
  UPDATE data_principal SET cache_epoch = cache_epoch + 1 WHERE id = 'prin-100234';
  BEGIN
    UPDATE data_principal SET cache_epoch = 1 WHERE id = 'prin-100234';
    RAISE EXCEPTION 'EPOCH GUARD BROKEN: cache_epoch decrement succeeded';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
END $$;

RESET ROLE;

\echo 'ALL_POSTGRES_INVARIANTS_VERIFIED'
