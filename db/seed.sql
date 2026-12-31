-- =============================================================================
-- TrustGate DPDP Consent Management Platform (v1.0)
-- UAT Seed Data (Customer 100234 + Notice-Only Strip + Legal Hold Rules)
-- =============================================================================

BEGIN;

SELECT set_config('app.tenant_id', 'bank-001', true);

INSERT INTO tenant (id, vendor_id, bank_name, branch_code, dpo_contact, grievance_contact)
VALUES (
  'bank-001',
  'vendor-cbs-in',
  'TrustGate Demo Co-operative Bank Ltd.',
  'BLR-001',
  'dpo@trustgatedemo.bank.in | +91-80-4000-1000',
  'grievance@trustgatedemo.bank.in | +91-80-4000-1001'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO legal_hold_rule (id, tenant_id, law_ref, description, retain_days)
VALUES
  ('lh-pmla-5yr', 'bank-001', 'PMLA 2002 Sec. 12 (5 Years)', 'Mandatory retention of customer identity and transaction records for 5 years after relationship cessation.', 1825),
  ('lh-rbi-kyc',  'bank-001', 'RBI Master Direction KYC', 'Statutory KYC record maintenance required for regulated banking entities.', 1825)
ON CONFLICT (id) DO NOTHING;

INSERT INTO purpose (
  id, tenant_id, code, title, description, legal_basis, retention_days, legal_hold_rule_id, allowed_modes, special_category
)
VALUES
  -- Notice-Only (Legal Obligations)
  ('pur-kyc', 'bank-001', 'ACCOUNT_KYC', 'Account opening & KYC (RBI/PMLA)',
   'Customer identification and due diligence mandated under RBI KYC Master Direction and PMLA.',
   'legal_obligation', 1825, 'lh-rbi-kyc', ARRAY['print_handover']::TEXT[], 'none'),
  ('pur-aml', 'bank-001', 'AML_SCREENING', 'AML screening & regulatory reporting',
   'Ongoing transaction monitoring and statutory financial crime compliance under PMLA.',
   'legal_obligation', 1825, 'lh-pmla-5yr', ARRAY['print_handover']::TEXT[], 'none'),
  ('pur-txn', 'bank-001', 'TXN_PROCESSING', 'Transaction processing',
   'Execution and settlement of customer-initiated banking instructions and payments.',
   'legal_obligation', 1825, 'lh-pmla-5yr', ARRAY['print_handover']::TEXT[], 'none'),

  -- Consent Required
  ('pur-mkt-wa', 'bank-001', 'MARKETING_WHATSAPP', 'WhatsApp promotional offers',
   'Send product offers, festive rates, and deposit promotions over WhatsApp.',
   'consent', 365, NULL, ARRAY['otp', 'whatsapp', 'print_handover', 'consent_manager']::TEXT[], 'none'),
  ('pur-cb', 'bank-001', 'CREDIT_BUREAU_ENQUIRY', 'Credit bureau enquiry',
   'Fetch credit history from licensed bureaus to evaluate loan eligibility.',
   'consent', 180, NULL, ARRAY['otp', 'whatsapp', 'print_handover', 'consent_manager']::TEXT[], 'none'),
  ('pur-colend', 'bank-001', 'CO_LENDING_SHARING', 'Co-lending partner data sharing',
   'Share application and repayment profile with empaneled co-lending NBFC partners.',
   'consent', 365, NULL, ARRAY['otp', 'print_handover']::TEXT[], 'co_lending'),
  ('pur-aeps', 'bank-001', 'AEPS_BIOMETRIC', 'AEPS biometric verification',
   'Capture Aadhaar-enabled biometric authentication at branch micro-ATM (Print in branch required).',
   'consent', 365, NULL, ARRAY['print_handover']::TEXT[], 'biometric_aeps'),
  ('pur-minor', 'bank-001', 'MINOR_SAVINGS', 'Minor savings account consent',
   'Verifiable guardian consent for operating a minor savings account (DPDP Sec. 9 / Rule 10).',
   'consent', 365, NULL, ARRAY['print_guardian_otp']::TEXT[], 'minor_account'),
  ('pur-insights', 'bank-001', 'ACCOUNT_INSIGHTS', 'Personalized financial insights',
   'Analyze savings balance trends to send optional personalized financial insights.',
   'consent', 365, NULL, ARRAY['otp', 'whatsapp', 'print_handover', 'consent_manager']::TEXT[], 'none')
ON CONFLICT (id) DO NOTHING;

-- Canonical UTF-8 SHA-256 hashes of the exact notice content strings below
INSERT INTO notice (id, tenant_id, purpose_id, version, language, content, content_hash, effective_from)
VALUES
  ('not-mkt-v21-en', 'bank-001', 'pur-mkt-wa', 'v2.1-en', 'en',
   'We will use your masked mobile number and product segment to send promotional offers on WhatsApp for 12 months. You may withdraw consent anytime via TrustGate or branch. Grievance: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. You may escalate unresolved grievances to the Data Protection Board of India.',
   'dcdf076b0180ed78460d22648f776d722c7294dde31c9be7d0113c8333f492ec',
   '2026-11-13T00:00:00Z'),
  ('not-cb-v14-en', 'bank-001', 'pur-cb', 'v1.4-en', 'en',
   'We will share your KYC identifiers with licensed credit bureaus to fetch your credit score for loan assessment (valid 6 months). You may withdraw consent anytime via TrustGate or branch. Grievance: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. You may escalate unresolved grievances to the Data Protection Board of India.',
   '636d477137d135769966a1b21fca49beffcd2af0aca092e204f6ead7b398dcb9',
   '2026-11-13T00:00:00Z'),
  ('not-colend-v10-en', 'bank-001', 'pur-colend', 'v1.0-en', 'en',
   'We will share your loan application and repayment summary with our empaneled co-lending partner for underwriting (valid 12 months). You may withdraw consent anytime via TrustGate or branch. Grievance: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. You may escalate unresolved grievances to the Data Protection Board of India.',
   '62a6b9cdd22b462ad4a6af8a45cd854c1fa29e9eb6120601124f67d090d50672',
   '2026-11-13T00:00:00Z'),
  ('not-insights-v10-en', 'bank-001', 'pur-insights', 'v1.0-en', 'en',
   'We will analyze your savings balance trends to send optional personalized financial insights (valid 12 months). You may withdraw consent anytime via TrustGate or branch. Grievance: grievance@trustgatedemo.bank.in | +91-80-4000-1001. DPO: dpo@trustgatedemo.bank.in | +91-80-4000-1000. You may escalate unresolved grievances to the Data Protection Board of India.',
   '638268da31f3e8182b81b2f702d518d25483ac286b333856a0045fc0e8423cb6',
   '2026-11-13T00:00:00Z')
ON CONFLICT (id) DO NOTHING;

INSERT INTO data_principal (
  id, tenant_id, cbs_customer_id, masked_mobile, dob, is_minor, kyc_status, language, cache_epoch
)
VALUES (
  'prin-100234', 'bank-001', '100234', '******7019', '1990-04-12', false, 'verified', 'en', 1
)
ON CONFLICT (id) DO NOTHING;

-- Customer 100234 consents: active, pending, expired, withdrawn, active (flagged)
INSERT INTO consent (
  id, tenant_id, principal_id, purpose_id, notice_id, status, channel, source,
  granted_at, withdrawn_at, expires_at, notification_flagged
)
VALUES
  -- Active marketing consent (demo withdrawal target)
  ('C-5001', 'bank-001', 'prin-100234', 'pur-mkt-wa', 'not-mkt-v21-en', 'active', 'whatsapp', 'direct',
   '2026-12-01T10:00:00Z', NULL, '2027-12-01T10:00:00Z', false),
  -- Pending print handover (awaiting checker approval)
  ('C-5002', 'bank-001', 'prin-100234', 'pur-colend', 'not-colend-v10-en', 'pending', 'print_handover', 'direct',
   NULL, NULL, NULL, false),
  -- Expired credit bureau consent (immutable renewal demo target -> new ID C-5006+)
  ('C-5003', 'bank-001', 'prin-100234', 'pur-cb', 'not-cb-v14-en', 'expired', 'otp', 'direct',
   '2026-01-15T09:00:00Z', NULL, '2026-07-15T09:00:00Z', false),
  -- Previously withdrawn marketing consent
  ('C-5004', 'bank-001', 'prin-100234', 'pur-mkt-wa', 'not-mkt-v21-en', 'withdrawn', 'otp', 'direct',
   '2025-11-20T08:30:00Z', '2026-10-10T11:00:00Z', '2026-11-20T08:30:00Z', false),
  -- Active (flagged) due to SMS gateway outage during receipt dispatch
  ('C-5005', 'bank-001', 'prin-100234', 'pur-insights', 'not-insights-v10-en', 'active', 'otp', 'direct',
   '2026-12-20T14:00:00Z', NULL, '2027-12-20T14:00:00Z', true)
ON CONFLICT (id) DO NOTHING;

COMMIT;
