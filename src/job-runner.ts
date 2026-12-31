import { computeBreachSlaSummary, findMinorToAdultTransitions, runRetentionExpiryJob } from "./jobs.ts";
import { initializePostgresAdapter } from "./pg-store.ts";
import { InMemoryTrustGateStore } from "./store.ts";

function parseEnv(raw: string | undefined): "uat" | "production" {
  return raw?.trim().toLowerCase() === "production" ? "production" : "uat";
}

function parseTenants(raw: string | undefined): string[] {
  const list = (raw ?? "bank-001")
    .split(",")
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
  return list.length > 0 ? list : ["bank-001"];
}

interface TenantJobReport {
  readonly tenant_id: string;
  readonly expired_consent_ids: readonly string[];
  readonly erasure_task_ids: readonly string[];
  readonly minor_to_adult_candidates: readonly {
    readonly principal_id: string;
    readonly cbs_customer_id: string;
    readonly turned_adult_on: string;
    readonly action_required: "reconsent_as_adult";
  }[];
  readonly breach_sla_summaries: readonly {
    readonly breach_id: string;
    readonly effective_due_at: string;
    readonly cert_in_overdue: boolean;
    readonly dpdp_alerts: readonly ("24h" | "48h" | "60h" | "overdue")[];
  }[];
}

async function main(): Promise<void> {
  const once = process.argv.includes("--once");
  if (!once) {
    console.error("Usage: node src/job-runner.ts --once");
    process.exit(1);
  }

  const env = parseEnv(process.env["TRUSTGATE_ENV"]);
  const allowInsecureDb = process.env["ALLOW_INSECURE_DB"]?.toLowerCase() === "true";
  const tenants = parseTenants(process.env["JOB_TENANTS"] ?? process.env["TENANT_ID"]);
  const now = new Date();
  const runId = `job-${now.getTime()}`;

  // Fail-fast: requires DATABASE_URL + TLS in production and enforces non-superuser trustgate_app.
  const pgInit = await initializePostgresAdapter({
    connectionString: process.env["DATABASE_URL"],
    env,
    allowInsecureDb,
  });

  const reports: TenantJobReport[] = [];

  try {
    if (pgInit) {
      for (const tenantId of tenants) {
        const expiry = await pgInit.adapter.runRetentionExpiryJob(
          tenantId,
          "system:job-runner",
          `${runId}-${tenantId}`,
        );
        const minors = await pgInit.adapter.listMinorPrincipals(tenantId);
        const adultTransitions = findMinorToAdultTransitions(minors, now);
        const breaches = await pgInit.adapter.listBreaches(tenantId);
        const breachSummaries = breaches
          .filter((b) => b.status !== "closed")
          .map((b) => {
            const summary = computeBreachSlaSummary(
              {
                aware_at: b.aware_at,
                board_report_due_at: b.board_report_due_at,
                extension_until: b.extension_until,
                board_initial_sent_at: b.board_initial_sent_at,
                board_report_sent_at: b.board_report_sent_at,
              },
              now,
            );
            return {
              breach_id: b.id,
              effective_due_at: summary.effective_due_at,
              cert_in_overdue: summary.cert_in_overdue,
              dpdp_alerts: summary.dpdp_alerts,
            };
          });

        reports.push({
          tenant_id: tenantId,
          expired_consent_ids: expiry.expired_consent_ids,
          erasure_task_ids: expiry.erasure_task_ids,
          minor_to_adult_candidates: adultTransitions.map((c) => ({
            principal_id: c.principal_id,
            cbs_customer_id: c.cbs_customer_id,
            turned_adult_on: c.turned_adult_on,
            action_required: c.action_required,
          })),
          breach_sla_summaries: breachSummaries,
        });
      }
    } else {
      // UAT offline preview (production already threw inside initializePostgresAdapter).
      const store = new InMemoryTrustGateStore();
      for (const tenantId of tenants) {
        const expiry = runRetentionExpiryJob(
          store,
          tenantId,
          tenantId === "bank-001" ? ["prin-100234"] : [],
          "system:job-runner",
        );
        const breaches = store.listBreaches(tenantId);
        reports.push({
          tenant_id: tenantId,
          expired_consent_ids: expiry.expired_consent_ids,
          erasure_task_ids: expiry.erasure_task_ids,
          minor_to_adult_candidates: [],
          breach_sla_summaries: breaches.map((b) => {
            const summary = computeBreachSlaSummary(
              {
                aware_at: b.aware_at,
                board_report_due_at: b.board_report_due_at,
                extension_until: b.extension_until,
                board_initial_sent_at: b.board_initial_sent_at,
                board_report_sent_at: b.board_report_sent_at,
              },
              now,
            );
            return {
              breach_id: b.id,
              effective_due_at: summary.effective_due_at,
              cert_in_overdue: summary.cert_in_overdue,
              dpdp_alerts: summary.dpdp_alerts,
            };
          }),
        });
      }
    }

    const output = {
      status: "ok",
      mode: pgInit ? "postgres" : "memory_uat",
      env,
      ran_at: now.toISOString(),
      tenants: reports,
    };
    console.log(JSON.stringify(output, null, 2));
  } finally {
    await pgInit?.pool.end?.().catch(() => undefined);
  }
}

void main().catch((err) => {
  console.error(
    JSON.stringify({
      status: "error",
      message: err instanceof Error ? err.message : String(err),
    }),
  );
  process.exit(1);
});
