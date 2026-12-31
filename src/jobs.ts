import type { InMemoryTrustGateStore } from "./store.ts";

export interface RetentionExpiryResult {
  readonly expired_consent_ids: readonly string[];
  readonly erasure_task_ids: readonly string[];
}

export interface MinorToAdultCandidate {
  readonly principal_id: string;
  readonly cbs_customer_id: string;
  readonly dob: string;
  readonly turned_adult_on: string;
  readonly action_required: "reconsent_as_adult";
}

export interface BreachSlaSummary {
  readonly effective_due_at: string;
  readonly hours_elapsed: number;
  readonly cert_in_6h_due_at: string;
  readonly cert_in_overdue: boolean;
  readonly dpdp_alerts: readonly ("24h" | "48h" | "60h" | "overdue")[];
}

/**
 * Retention-expiry job: transitions active consents whose `expires_at <= now`
 * to `expired`, bumps principal `cache_epoch` synchronously, appends audit logs,
 * and enqueues an erasure task for each expired record.
 */
export function runRetentionExpiryJob(
  store: InMemoryTrustGateStore,
  tenantId: string,
  principalIds: readonly string[],
  actor = "system:retention-job",
): RetentionExpiryResult {
  const nowMs = store.now().getTime();
  const expiredConsentIds: string[] = [];
  const erasureTaskIds: string[] = [];

  for (const principalId of principalIds) {
    const consents = store.listConsentsForPrincipal(tenantId, principalId);
    for (const consent of consents) {
      if (consent.status !== "active" || !consent.expires_at) {
        continue;
      }
      if (new Date(consent.expires_at).getTime() <= nowMs) {
        store.transitionConsentStatus(tenantId, consent.id, "expired", actor, {
          reason: "retention_period_elapsed",
        });
        const task = store.createErasureTask(
          tenantId,
          consent.principal_id,
          consent.id,
          actor,
        );
        expiredConsentIds.push(consent.id);
        erasureTaskIds.push(task.id);
      }
    }
  }

  return {
    expired_consent_ids: expiredConsentIds,
    erasure_task_ids: erasureTaskIds,
  };
}

/**
 * Identifies minors (`is_minor = true`) whose DOB places them at age >= 18 as of
 * `asOfDate`. Never auto-grants adult consent — emits a `reconsent_as_adult`
 * action list so the bank collects fresh, direct adult consent.
 */
export function findMinorToAdultTransitions(
  principals: readonly {
    readonly id: string;
    readonly cbs_customer_id: string;
    readonly dob: string | null;
    readonly is_minor: boolean;
  }[],
  asOfDate = new Date(),
): MinorToAdultCandidate[] {
  const asOfMs = asOfDate.getTime();
  const candidates: MinorToAdultCandidate[] = [];

  for (const p of principals) {
    if (!p.is_minor || !p.dob) {
      continue;
    }
    const dob = new Date(`${p.dob.slice(0, 10)}T00:00:00.000Z`);
    if (Number.isNaN(dob.getTime())) {
      continue;
    }
    const eighteenth = new Date(
      Date.UTC(dob.getUTCFullYear() + 18, dob.getUTCMonth(), dob.getUTCDate()),
    );
    if (eighteenth.getTime() <= asOfMs) {
      candidates.push({
        principal_id: p.id,
        cbs_customer_id: p.cbs_customer_id,
        dob: p.dob.slice(0, 10),
        turned_adult_on: eighteenth.toISOString().slice(0, 10),
        action_required: "reconsent_as_adult",
      });
    }
  }

  return candidates;
}

/**
 * Computes parallel Indian banking breach SLA clocks:
 * - CERT-In Direction (2022): 6-hour initial cyber incident report window
 * - DPDP Rules, 2025: 72-hour detailed Board report window (honoring `extension_until`)
 *   with alert markers at 24h / 48h / 60h / overdue.
 */
export function computeBreachSlaSummary(
  params: {
    readonly aware_at: string;
    readonly board_report_due_at: string;
    readonly extension_until: string | null;
    readonly board_initial_sent_at: string | null;
    readonly board_report_sent_at: string | null;
  },
  now = new Date(),
): BreachSlaSummary {
  const awareMs = new Date(params.aware_at).getTime();
  const effectiveDueIso = params.extension_until ?? params.board_report_due_at;
  const effectiveDueMs = new Date(effectiveDueIso).getTime();
  const certInDueMs = awareMs + 6 * 60 * 60 * 1000;
  const hoursElapsed = Math.max(0, (now.getTime() - awareMs) / (60 * 60 * 1000));

  const alerts: ("24h" | "48h" | "60h" | "overdue")[] = [];
  if (!params.board_report_sent_at) {
    if (hoursElapsed >= 24) alerts.push("24h");
    if (hoursElapsed >= 48) alerts.push("48h");
    if (hoursElapsed >= 60) alerts.push("60h");
    if (now.getTime() > effectiveDueMs) alerts.push("overdue");
  }

  return {
    effective_due_at: effectiveDueIso,
    hours_elapsed: Math.round(hoursElapsed * 100) / 100,
    cert_in_6h_due_at: new Date(certInDueMs).toISOString(),
    cert_in_overdue: !params.board_initial_sent_at && now.getTime() > certInDueMs,
    dpdp_alerts: alerts,
  };
}
