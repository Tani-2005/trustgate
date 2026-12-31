import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = process.cwd();
const schemaSql = readFileSync(join(ROOT, "db/schema.sql"), "utf8");
const seedSql = readFileSync(join(ROOT, "db/seed.sql"), "utf8");
const openapiYaml = readFileSync(join(ROOT, "openapi.yaml"), "utf8");

describe("Database schema invariants (db/schema.sql)", () => {
  const coreTables = [
    "tenant",
    "data_principal",
    "legal_hold_rule",
    "purpose",
    "notice",
    "consent",
    "consent_event",
    "erasure_task",
    "rights_request",
    "breach_case",
    "audit_log",
  ];

  it("defines all 11 PRD core tables plus runtime support tables", () => {
    for (const table of [
      ...coreTables,
      "outbox_event",
      "idempotency_key",
      "cm_replay_guard",
      "otp_challenge",
      "notification_delivery",
    ]) {
      assert.match(
        schemaSql,
        new RegExp(`CREATE TABLE ${table}\\s*\\(`),
        `Missing table ${table}`,
      );
    }
  });

  it("protects consent_event and audit_log with append-only triggers", () => {
    assert.match(schemaSql, /BEFORE UPDATE OR DELETE ON consent_event/);
    assert.match(schemaSql, /BEFORE TRUNCATE ON consent_event/);
    assert.match(schemaSql, /BEFORE UPDATE OR DELETE ON audit_log/);
    assert.match(schemaSql, /BEFORE TRUNCATE ON audit_log/);
  });

  it("enforces fail-closed Row-Level Security and renewal immutability", () => {
    assert.match(schemaSql, /FORCE ROW LEVEL SECURITY/);
    assert.match(schemaSql, /NULLIF\(current_setting\('app\.tenant_id', true\), ''\)/);
    assert.match(schemaSql, /tg_enforce_consent_state_machine/);
    assert.match(schemaSql, /uq_consent_one_active/);
    assert.match(schemaSql, /UNIQUE \(tenant_id, prev_hash\)/);
  });

  it("seeds Customer 100234 with active, pending, expired, withdrawn, and flagged consents", () => {
    assert.match(seedSql, /'100234'/);
    assert.match(seedSql, /'C-5001'/);
    assert.match(seedSql, /'C-5002'/);
    assert.match(seedSql, /'C-5003'/);
    assert.match(seedSql, /'C-5004'/);
    assert.match(seedSql, /'C-5005'/);
    assert.match(seedSql, /'AML_SCREENING'/);
    assert.match(seedSql, /'ACCOUNT_KYC'/);
  });

  it("uses authentic SHA-256 content_hash values and leaves C-5003 renewable without active-index conflict", () => {
    const noticeRegex =
      /\('not-[^']+',\s*'bank-001',\s*'([^']+)',\s*'[^']+',\s*'en',\s*\n\s*'([^']+)',\s*\n\s*'([0-9a-f]{64})'/g;
    const notices = [...seedSql.matchAll(noticeRegex)];
    assert.ok(notices.length >= 4);
    for (const match of notices) {
      const content = match[2]!;
      const expectedHash = match[3]!;
      const actualHash = createHash("sha256").update(content, "utf8").digest("hex");
      assert.equal(actualHash, expectedHash, `Notice hash mismatch for ${match[1]}`);
    }

    const activePurposes = [
      ...seedSql.matchAll(/\('C-\d+',\s*'bank-001',\s*'prin-100234',\s*'([^']+)',\s*'[^']+',\s*'active'/g),
    ].map((m) => m[1]!);
    assert.equal(
      new Set(activePurposes).size,
      activePurposes.length,
      "Active seeded consents must have distinct purpose_id values",
    );
    assert.equal(
      activePurposes.includes("pur-cb"),
      false,
      "pur-cb must not already have an active consent so C-5003 can renew cleanly to C-5006",
    );
  });
});

describe("OpenAPI contract invariants (openapi.yaml)", () => {
  const requiredPaths = [
    "/v1/notices/current:",
    "/v1/consents:",
    "/v1/consents/check:",
    "/v1/consents/{id}/withdraw:",
    "/v1/consents/{id}/approve:",
    "/v1/principals/{id}/consents:",
    "/v1/consent-manager/artefacts:",
    "/v1/rights-requests:",
    "/v1/breaches:",
    "/v1/audit/verify:",
  ];

  it("uses OpenAPI 3.1.0 with no tabs and defines all PRD endpoints", () => {
    assert.match(openapiYaml, /^openapi: 3\.1\.0/m);
    assert.equal(openapiYaml.includes("\t"), false, "YAML must not contain tabs");
    for (const endpoint of requiredPaths) {
      assert.equal(
        openapiYaml.includes(endpoint),
        true,
        `Missing OpenAPI endpoint ${endpoint}`,
      );
    }
  });

  it("requires Idempotency-Key header on mutations and defines fail-closed 503 check response", () => {
    assert.match(openapiYaml, /name: Idempotency-Key/);
    assert.match(openapiYaml, /"503":\s*\n\s*description: Fail-closed outage response/);
  });
});
