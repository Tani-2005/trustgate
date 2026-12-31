import { createFileRoute } from "@tanstack/react-router";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  FileCheck2,
  FlaskConical,
  Link2,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

import { ConsoleShell } from "@/components/console-shell";
import { useConsentService } from "@/components/service-context";
import {
  AckStagePill,
  ErasureStatusPill,
  formatDateOnly,
  formatDateTime,
} from "@/components/status-pill";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  api,
  isFixtureMode,
  type AuditLogEntry,
  type AuditVerifyResponse,
  type BreachCaseItem,
  type BreachSeverity,
  type ErasureTaskItem,
  type EvalScenario,
  type RightsRequestItem,
  type RightsRequestType,
  type ValidatorEvalResponse,
} from "@/lib/api";
import {
  fixtureAudit,
  fixtureAuditVerify,
  fixtureBreaches,
  fixtureErasureTasks,
  fixtureRights,
} from "@/lib/fixtures";

export const Route = createFileRoute("/ops")({
  validateSearch: (search: Record<string, unknown>): { fixture?: "1" } =>
    search["fixture"] === "1" ? { fixture: "1" } : {},
  component: OpsProofConsole,
});

function OpsProofConsole() {
  const search = Route.useSearch();
  const fixtureMode = isFixtureMode(search);
  const service = useConsentService();

  const [auditItems, setAuditItems] = useState<AuditLogEntry[]>([]);
  const [auditVerify, setAuditVerify] = useState<AuditVerifyResponse | null>(null);
  const [erasureTasks, setErasureTasks] = useState<ErasureTaskItem[]>([]);
  const [rightsRequests, setRightsRequests] = useState<RightsRequestItem[]>([]);
  const [breaches, setBreaches] = useState<BreachCaseItem[]>([]);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [announcement, setAnnouncement] = useState("");

  // Legal hold inputs per task
  const [holdRuleId, setHoldRuleId] = useState("lh-pmla-5yr");
  const [holdReason, setHoldReason] = useState("Retained under PMLA Sec. 12 statutory mandate");

  // New rights request form
  const [rightsType, setRightsType] = useState<RightsRequestType>("access");
  const [rightsSummary, setRightsSummary] = useState("");

  // New breach form
  const [breachTitle, setBreachTitle] = useState("");
  const [breachSeverity, setBreachSeverity] = useState<BreachSeverity>("high");
  const [breachAffected, setBreachAffected] = useState("25");

  // Dev / UAT AI evals
  const [evalResult, setEvalResult] = useState<{
    scenario: EvalScenario;
    result: ValidatorEvalResponse;
  } | null>(null);

  const loadAll = useCallback(async () => {
    setErrorMessage(null);
    if (fixtureMode) {
      setAuditItems(fixtureAudit.items);
      setAuditVerify(fixtureAuditVerify);
      setErasureTasks(fixtureErasureTasks.items);
      setRightsRequests(fixtureRights.items);
      setBreaches(fixtureBreaches.items);
      return;
    }
    try {
      const [aud, ver, er, rr, br] = await Promise.all([
        api.audit(),
        api.verifyAuditChain(),
        api.erasureTasks(),
        api.rightsRequests(),
        api.breaches(),
      ]);
      setAuditItems(aud.items);
      setAuditVerify(ver);
      setErasureTasks(er.items);
      setRightsRequests(rr.items);
      setBreaches(br.items);
    } catch (err) {
      service.reportError(err);
      setErrorMessage(err instanceof Error ? err.message : "Failed to load ops data.");
    }
  }, [fixtureMode, service]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleVerifyAudit() {
    if (fixtureMode) return;
    try {
      const res = await api.verifyAuditChain();
      setAuditVerify(res);
      setAnnouncement(
        res.valid
          ? `Audit chain verified (${res.checked_count} entries).`
          : `Audit chain integrity FAILED at ${res.broken_id}.`,
      );
    } catch (err) {
      service.reportError(err);
      setErrorMessage(err instanceof Error ? err.message : "Verification failed.");
    }
  }

  async function handleSimulateTamper() {
    if (fixtureMode || auditItems.length === 0) return;
    const target = auditItems[Math.min(1, auditItems.length - 1)]!;
    try {
      const res = await api.tamperAuditRow({
        audit_id: target.id,
        field: "action",
        new_value: "tampered.action.uat",
      });
      setAuditVerify(res.verify);
      const updated = await api.audit();
      setAuditItems(updated.items);
      setAnnouncement(`Tamper simulated on ${target.id}; verify valid=${String(res.verify.valid)}.`);
    } catch (err) {
      service.reportError(err);
      setErrorMessage(err instanceof Error ? err.message : "Tamper simulation failed.");
    }
  }

  async function handleErasureAction(task: ErasureTaskItem, status: "done" | "held") {
    if (fixtureMode) return;
    setErrorMessage(null);
    try {
      await api.updateErasureTask(
        task.id,
        status === "held"
          ? {
              status: "held",
              held_by_rule_id: holdRuleId,
              hold_reason: holdReason,
            }
          : { status: "done" },
      );
      setAnnouncement(`Erasure task ${task.id} updated to ${status}.`);
      await loadAll();
    } catch (err) {
      service.reportError(err);
      setErrorMessage(err instanceof Error ? err.message : "Erasure update failed.");
    }
  }

  async function handleCreateRights(event: FormEvent) {
    event.preventDefault();
    if (fixtureMode || !rightsSummary.trim()) return;
    try {
      await api.createRightsRequest({
        principal_id: "100234",
        type: rightsType,
        summary: rightsSummary.trim(),
      });
      setRightsSummary("");
      setAnnouncement("Rights request created with 90-day SLA.");
      await loadAll();
    } catch (err) {
      service.reportError(err);
      setErrorMessage(err instanceof Error ? err.message : "Failed to create rights request.");
    }
  }

  async function handleOpenBreach(event: FormEvent) {
    event.preventDefault();
    if (fixtureMode || !breachTitle.trim()) return;
    try {
      await api.openBreach({
        title: breachTitle.trim(),
        severity: breachSeverity,
        aware_at: new Date().toISOString(),
        affected_count: Math.max(0, Number.parseInt(breachAffected, 10) || 0),
      });
      setBreachTitle("");
      setAnnouncement("Breach case opened; 72-hour Board report clock started.");
      await loadAll();
    } catch (err) {
      service.reportError(err);
      setErrorMessage(err instanceof Error ? err.message : "Failed to open breach case.");
    }
  }

  async function handleMarkBreachIntimation(
    breach: BreachCaseItem,
    field: "board_initial_sent_at" | "individuals_intimated_at",
  ) {
    if (fixtureMode) return;
    try {
      await api.updateBreach(breach.id, { [field]: new Date().toISOString() });
      await loadAll();
    } catch (err) {
      service.reportError(err);
      setErrorMessage(err instanceof Error ? err.message : "Failed to update breach.");
    }
  }

  async function runEval(scenario: EvalScenario) {
    if (fixtureMode) return;
    setErrorMessage(null);
    try {
      const result = await api.aiEval(scenario);
      setEvalResult({ scenario, result });
      setAnnouncement(`Eval ${scenario}: valid=${String(result.valid)}.`);
    } catch (err) {
      service.reportError(err);
      setErrorMessage(err instanceof Error ? err.message : "AI eval failed.");
    }
  }

  return (
    <ConsoleShell
      page="ops"
      fixtureMode={fixtureMode}
      title="Ops & Proof Console"
      description="Tamper-evident audit verification, erasure/legal holds, 90-day rights SLA, and 72-hour breach reporting."
    >
      <div aria-live="polite" className="sr-only">
        {announcement}
      </div>

      {errorMessage && (
        <div className="error-banner" role="alert">
          {errorMessage}
        </div>
      )}

      {/* Executive Ops KPI Strip */}
      <section className="kpi-grid" aria-label="Operations summary">
        <div className={`kpi-card ${auditVerify?.valid === false ? "" : "kpi-card--active"}`}
          style={auditVerify?.valid === false ? { borderTopColor: "#dc2626" } : undefined}
        >
          <span className="kpi-label">Audit Hash Chain</span>
          <span className="kpi-value text-lg">
            {auditVerify ? (auditVerify.valid ? "VERIFIED" : "BROKEN") : "—"}
          </span>
        </div>
        <div className="kpi-card kpi-card--pending">
          <span className="kpi-label">Erasure / Hold Tasks</span>
          <span className="kpi-value">{erasureTasks.length}</span>
        </div>
        <div className="kpi-card kpi-card--expired">
          <span className="kpi-label">Rights Requests (90d)</span>
          <span className="kpi-value">{rightsRequests.length}</span>
        </div>
        <div className="kpi-card kpi-card--withdrawn" style={{ borderTopColor: "#d97706" }}>
          <span className="kpi-label">Breach Cases (72h)</span>
          <span className="kpi-value">{breaches.length}</span>
        </div>
      </section>

      <Tabs defaultValue="audit" className="space-y-4">
        <TabsList aria-label="Ops and Proof sections">
          <TabsTrigger value="audit">Tab A — Audit Chain</TabsTrigger>
          <TabsTrigger value="erasure">Tab B — Erasure, Legal Hold &amp; Rights</TabsTrigger>
          <TabsTrigger value="breach">Tab C — Breach Timer</TabsTrigger>
        </TabsList>

        {/* Tab A: Audit Chain */}
        <TabsContent value="audit" className="space-y-3">
          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">
                <Link2 className="h-4 w-4 text-teal-700" aria-hidden="true" />
                SHA-256 Hash-Linked Audit Log
              </h2>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  className="btn btn--teal btn--sm"
                  disabled={fixtureMode}
                  onClick={() => void handleVerifyAudit()}
                >
                  <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Verify audit chain
                </button>
                <button
                  type="button"
                  className="btn btn--danger btn--sm"
                  disabled={fixtureMode || auditItems.length === 0}
                  onClick={() => void handleSimulateTamper()}
                >
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  Simulate row tamper (UAT)
                </button>
              </div>
            </div>

            {auditVerify && (
              <div
                className={auditVerify.valid ? "success-banner m-3" : "error-banner m-3"}
                role="status"
                aria-live="polite"
              >
                <div className="flex items-center gap-2">
                  {auditVerify.valid ? (
                    <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
                  ) : (
                    <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
                  )}
                  <strong>
                    {auditVerify.valid
                      ? `Audit Chain VERIFIED (${auditVerify.checked_count} entries)`
                      : `Audit Chain BROKEN at ${auditVerify.broken_id ?? "unknown"} (${auditVerify.reason})`}
                  </strong>
                </div>
                {!auditVerify.valid && (
                  <div className="mono text-xs mt-1">
                    Expected: {auditVerify.expected_hash ?? auditVerify.expected_prev_hash}
                    <br />
                    Actual: {auditVerify.actual_hash ?? auditVerify.actual_prev_hash}
                  </div>
                )}
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Seq / ID</th>
                    <th>Action</th>
                    <th>Actor &amp; Entity</th>
                    <th>prev_hash → hash</th>
                  </tr>
                </thead>
                <tbody>
                  {auditItems.map((entry) => (
                    <tr key={entry.id}>
                      <td className="mono text-xs">
                        #{entry.seq} · {entry.id}
                        <div className="text-slate-500">{formatDateTime(entry.ts)}</div>
                      </td>
                      <td className="mono text-xs font-semibold">{entry.action}</td>
                      <td className="text-xs">
                        <div>{entry.actor}</div>
                        <div className="mono text-slate-500">
                          {entry.entity}:{entry.entity_id}
                        </div>
                      </td>
                      <td className="text-[11px] text-slate-600">
                        <div className="flex flex-col gap-1">
                          <span className="hash-pill">{entry.prev_hash.slice(0, 14)}…</span>
                          <span className="hash-pill">→ {entry.hash.slice(0, 14)}…</span>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </TabsContent>

        {/* Tab B: Erasure, Legal Hold & Rights */}
        <TabsContent value="erasure" className="space-y-4">
          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">Erasure &amp; Legal Hold Queue</h2>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <label htmlFor="hold-rule-select" className="font-semibold text-slate-600">
                  Hold rule
                </label>
                <select
                  id="hold-rule-select"
                  className="field-select w-40 py-1"
                  value={holdRuleId}
                  onChange={(e) => setHoldRuleId(e.target.value)}
                >
                  <option value="lh-pmla-5yr">PMLA 5yr</option>
                  <option value="lh-rbi-kyc">RBI KYC</option>
                </select>
                <label htmlFor="hold-reason-input" className="font-semibold text-slate-600">
                  Reason
                </label>
                <input
                  id="hold-reason-input"
                  className="field-input w-56 py-1"
                  value={holdReason}
                  onChange={(e) => setHoldReason(e.target.value)}
                />
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Task / Consent</th>
                    <th>Status</th>
                    <th>Processor Acks</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {erasureTasks.length === 0 && (
                    <tr>
                      <td colSpan={4} className="text-slate-500">
                        Withdraw an active consent on Screen 1 to enqueue an erasure task.
                      </td>
                    </tr>
                  )}
                  {erasureTasks.map((task) => (
                    <tr key={task.id}>
                      <td className="mono text-xs">
                        <div className="font-semibold">{task.id}</div>
                        <div className="text-slate-500">Consent: {task.consent_id}</div>
                      </td>
                      <td>
                        <ErasureStatusPill status={task.status} />
                        {task.hold_reason && (
                          <div className="text-xs text-amber-800 mt-1">
                            {task.held_by_rule_id}: {task.hold_reason}
                          </div>
                        )}
                      </td>
                      <td>
                        <div className="flex flex-wrap gap-1.5">
                          {task.processor_acks.map((ack) => (
                            <span key={ack.processor_name} className="text-xs">
                              <span className="mono">{ack.processor_name}</span>:{" "}
                              <AckStagePill stage={ack.stage} />
                            </span>
                          ))}
                        </div>
                      </td>
                      <td>
                        <div className="flex gap-1.5">
                          <button
                            type="button"
                            className="btn btn--secondary btn--sm"
                            disabled={fixtureMode || task.status !== "pending"}
                            onClick={() => void handleErasureAction(task, "done")}
                          >
                            Mark erased
                          </button>
                          <button
                            type="button"
                            className="btn btn--secondary btn--sm"
                            disabled={fixtureMode || task.status !== "pending"}
                            onClick={() => void handleErasureAction(task, "held")}
                          >
                            Keep with reason
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">90-Day Rights &amp; Grievance Requests</h2>
            </div>
            <div className="panel-body space-y-3">
              <form onSubmit={(e) => void handleCreateRights(e)} className="flex flex-wrap gap-2">
                <label htmlFor="rights-type-select" className="sr-only">
                  Rights request type
                </label>
                <select
                  id="rights-type-select"
                  className="field-select w-40"
                  value={rightsType}
                  onChange={(e) => setRightsType(e.target.value as RightsRequestType)}
                >
                  <option value="access">Access</option>
                  <option value="correction">Correction</option>
                  <option value="erasure">Erasure</option>
                  <option value="nomination">Nomination</option>
                  <option value="grievance">Grievance</option>
                </select>
                <label htmlFor="rights-summary-input" className="sr-only">
                  Request summary
                </label>
                <input
                  id="rights-summary-input"
                  className="field-input flex-1 min-w-56"
                  placeholder="Request summary for customer 100234..."
                  value={rightsSummary}
                  onChange={(e) => setRightsSummary(e.target.value)}
                />
                <button type="submit" className="btn btn--primary" disabled={fixtureMode}>
                  Log Request
                </button>
              </form>

              <table className="data-table">
                <thead>
                  <tr>
                    <th>ID / Type</th>
                    <th>Summary</th>
                    <th>Status</th>
                    <th>Received → 90-Day Due</th>
                  </tr>
                </thead>
                <tbody>
                  {rightsRequests.map((r) => (
                    <tr key={r.id}>
                      <td className="mono text-xs">
                        <div className="font-semibold">{r.id}</div>
                        <div className="uppercase text-slate-500">{r.type}</div>
                      </td>
                      <td className="text-xs">{r.summary}</td>
                      <td>
                        <span className="status-pill status-pill--pending">{r.status}</span>
                      </td>
                      <td className="mono text-xs">
                        {formatDateOnly(r.received_at)} → {formatDateOnly(r.due_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </TabsContent>

        {/* Tab C: Breach Response Timer */}
        <TabsContent value="breach" className="space-y-3">
          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">72-Hour Breach Response Timer</h2>
            </div>
            <div className="panel-body space-y-3">
              <form onSubmit={(e) => void handleOpenBreach(e)} className="flex flex-wrap gap-2">
                <label htmlFor="breach-title" className="sr-only">
                  Breach incident title
                </label>
                <input
                  id="breach-title"
                  className="field-input flex-1 min-w-56"
                  placeholder="Incident title..."
                  value={breachTitle}
                  onChange={(e) => setBreachTitle(e.target.value)}
                />
                <label htmlFor="breach-severity" className="sr-only">
                  Severity
                </label>
                <select
                  id="breach-severity"
                  className="field-select w-32"
                  value={breachSeverity}
                  onChange={(e) => setBreachSeverity(e.target.value as BreachSeverity)}
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
                <label htmlFor="breach-affected" className="sr-only">
                  Affected count
                </label>
                <input
                  id="breach-affected"
                  type="number"
                  min={0}
                  className="field-input mono w-28"
                  value={breachAffected}
                  onChange={(e) => setBreachAffected(e.target.value)}
                />
                <button type="submit" className="btn btn--danger" disabled={fixtureMode}>
                  Open Breach Case
                </button>
              </form>

              <table className="data-table">
                <thead>
                  <tr>
                    <th>Case</th>
                    <th>Aware → 72h Due</th>
                    <th>Alert Markers (24h/48h/60h)</th>
                    <th>Intimations</th>
                  </tr>
                </thead>
                <tbody>
                  {breaches.length === 0 && (
                    <tr>
                      <td colSpan={4} className="text-slate-500">
                        No active breach cases.
                      </td>
                    </tr>
                  )}
                  {breaches.map((b) => (
                    <tr key={b.id}>
                      <td>
                        <div className="font-semibold text-slate-900">{b.title}</div>
                        <div className="mono text-xs text-slate-500">
                          {b.id} · {b.severity} · {b.affected_count} affected
                        </div>
                      </td>
                      <td className="mono text-xs">
                        <div>Aware: {formatDateTime(b.aware_at)}</div>
                        <div>Due: {formatDateTime(b.board_report_due_at)}</div>
                        {b.extension_until && (
                          <div>Ext: {formatDateTime(b.extension_until)}</div>
                        )}
                        {(() => {
                          const elapsedHrs = Math.max(
                            0,
                            (Date.now() - new Date(b.aware_at).getTime()) / (60 * 60 * 1000),
                          );
                          const pct = Math.min(100, Math.round((elapsedHrs / 72) * 100));
                          const color =
                            elapsedHrs >= 60
                              ? "#dc2626"
                              : elapsedHrs >= 48
                                ? "#d97706"
                                : elapsedHrs >= 24
                                  ? "#f59e0b"
                                  : "#0f766e";
                          return (
                            <div className="mt-1.5">
                              <div className="flex justify-between text-[10px] text-slate-500">
                                <span>{elapsedHrs.toFixed(0)}h elapsed</span>
                                <span>72h SLA</span>
                              </div>
                              <div className="sla-track">
                                <div
                                  className="sla-fill"
                                  style={{ width: `${pct}%`, background: color }}
                                />
                              </div>
                            </div>
                          );
                        })()}
                      </td>
                      <td>
                        <div className="flex flex-wrap gap-1">
                          {(b.alerts ?? []).length === 0 ? (
                            <span className="status-pill status-pill--active">Within window</span>
                          ) : (
                            (b.alerts ?? []).map((marker) => (
                              <span key={marker} className="status-pill status-pill--flagged">
                                {marker}
                              </span>
                            ))
                          )}
                        </div>
                      </td>
                      <td>
                        <div className="flex flex-wrap gap-1.5">
                          <button
                            type="button"
                            className="btn btn--secondary btn--sm"
                            disabled={fixtureMode || Boolean(b.board_initial_sent_at)}
                            onClick={() =>
                              void handleMarkBreachIntimation(b, "board_initial_sent_at")
                            }
                          >
                            {b.board_initial_sent_at ? "Board notified" : "Notify Board"}
                          </button>
                          <button
                            type="button"
                            className="btn btn--secondary btn--sm"
                            disabled={fixtureMode || Boolean(b.individuals_intimated_at)}
                            onClick={() =>
                              void handleMarkBreachIntimation(b, "individuals_intimated_at")
                            }
                          >
                            {b.individuals_intimated_at ? "Users notified" : "Notify Users"}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </TabsContent>
      </Tabs>

      {/* Collapsible Dev / UAT AI Evals */}
      <details className="panel">
        <summary className="panel-header cursor-pointer">
          <span className="panel-title">
            <FlaskConical className="h-4 w-4 text-slate-600" aria-hidden="true" />
            Dev / UAT AI Evals
          </span>
          <span className="status-pill status-pill--withdrawn mono">
            {service.llmEnabled === false ? "deterministic_off" : "LLM_ENABLED"}
          </span>
        </summary>
        <div className="panel-body space-y-3">
          <div className="check-grid">
            {(
              [
                ["wrong_date", "Wrong date", "EXPECT REJECT"],
                ["missing_withdrawal", "Missing withdrawal", "EXPECT REJECT"],
                ["leaked_str", "Leaked STR", "EXPECT REJECT"],
                ["prompt_injection", "Prompt-injection trap", "EXPECT REJECT"],
                ["deterministic_off", "deterministic_off", "EXPECT PASS"],
              ] as const
            ).map(([scenario, label, expected]) => (
              <button
                key={scenario}
                type="button"
                className="eval-card"
                disabled={fixtureMode}
                onClick={() => void runEval(scenario)}
              >
                <span className="font-semibold text-xs text-slate-900">{label}</span>
                <span
                  className={`status-pill mono text-[10px] ${
                    expected === "EXPECT PASS"
                      ? "status-pill--active"
                      : "status-pill--failed"
                  }`}
                >
                  {expected}
                </span>
              </button>
            ))}
          </div>

          {evalResult && (
            <div
              className={evalResult.result.valid ? "info-banner" : "warn-banner"}
              role="status"
            >
              <strong className="mono">
                {evalResult.scenario} → valid={String(evalResult.result.valid)} (mode=
                {evalResult.result.mode})
              </strong>
              {evalResult.result.violations.length > 0 && (
                <ul className="list-disc pl-5 mt-1 text-xs">
                  {evalResult.result.violations.map((v, i) => (
                    <li key={`${v.code}-${i}`}>
                      <span className="mono font-semibold">{v.code}</span>: {v.message}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      </details>
    </ConsoleShell>
  );
}
