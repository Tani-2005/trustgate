import { createFileRoute } from "@tanstack/react-router";
import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Power,
  RefreshCw,
  ShieldCheck,
  Zap,
} from "lucide-react";

import { ConsoleShell } from "@/components/console-shell";
import { useConsentService } from "@/components/service-context";
import { formatDateTime } from "@/components/status-pill";
import {
  api,
  isFixtureMode,
  type ConsentCheckEnvelope,
  type NotificationDeliveryItem,
} from "@/lib/api";
import { fixtureNotifications } from "@/lib/fixtures";

export const Route = createFileRoute("/status")({
  validateSearch: (search: Record<string, unknown>): { fixture?: "1" } =>
    search["fixture"] === "1" ? { fixture: "1" } : {},
  component: StatusCheckConsole,
});

const CHECK_PURPOSES = [
  { code: "CREDIT_BUREAU_ENQUIRY", label: "Credit bureau enquiry (consent)" },
  { code: "MARKETING_WHATSAPP", label: "WhatsApp promotions (consent)" },
  { code: "AML_SCREENING", label: "AML screening (legal_obligation)" },
  { code: "CO_LENDING_SHARING", label: "Co-lending sharing (consent)" },
] as const;

function StatusCheckConsole() {
  const search = Route.useSearch();
  const fixtureMode = isFixtureMode(search);
  const service = useConsentService();

  const [notifications, setNotifications] = useState<NotificationDeliveryItem[]>([]);
  const [notifError, setNotifError] = useState<string | null>(null);
  const [checkPrincipal, setCheckPrincipal] = useState("100234");
  const [checkResult, setCheckResult] = useState<{
    purpose: string;
    envelope: ConsentCheckEnvelope;
  } | null>(null);
  const [checkHistory, setCheckHistory] = useState<
    Array<{ purpose: string; httpStatus: number; allowed: boolean; basis: string; at: string }>
  >([]);
  const [checkError, setCheckError] = useState<string | null>(null);
  const [checkingPurpose, setCheckingPurpose] = useState<string | null>(null);
  const [toggleBusy, setToggleBusy] = useState(false);
  const [toggleError, setToggleError] = useState<string | null>(null);
  const [announcement, setAnnouncement] = useState("");

  const loadNotifications = useCallback(async () => {
    setNotifError(null);
    if (fixtureMode) {
      setNotifications(fixtureNotifications.items);
      return;
    }
    try {
      const res = await api.notifications();
      setNotifications(res.items);
    } catch (err) {
      service.reportError(err);
      setNotifError(err instanceof Error ? err.message : "Failed to load notifications.");
    }
  }, [fixtureMode, service]);

  useEffect(() => {
    void loadNotifications();
  }, [loadNotifications]);

  async function runCheck(purpose: string) {
    if (fixtureMode) return;
    setCheckingPurpose(purpose);
    setCheckError(null);
    try {
      const envelope = await api.checkConsent(checkPrincipal.trim() || "100234", purpose);
      setCheckResult({ purpose, envelope });
      setCheckHistory((prev) => [
        {
          purpose,
          httpStatus: envelope.httpStatus,
          allowed: envelope.data.allowed,
          basis: envelope.data.basis,
          at: envelope.data.checked_at,
        },
        ...prev.slice(0, 5),
      ]);
      setAnnouncement(
        `Check ${purpose}: allowed ${String(envelope.data.allowed)}, basis ${envelope.data.basis}.`,
      );
      if (envelope.httpStatus === 503) {
        await service.refreshHealth();
      }
    } catch (err) {
      service.reportError(err);
      setCheckResult(null);
      setCheckError(err instanceof Error ? err.message : "Check API request failed.");
    } finally {
      setCheckingPurpose(null);
    }
  }

  async function toggleService() {
    if (fixtureMode) return;
    setToggleBusy(true);
    setToggleError(null);
    try {
      const nextEnabled = service.status !== "online";
      const res = await api.setConsentServiceEnabled(nextEnabled);
      await service.refreshHealth();
      setAnnouncement(
        res.consent_service_enabled
          ? "Consent service started."
          : "Consent service stopped (fail-closed).",
      );
    } catch (err) {
      service.reportError(err);
      setToggleError(err instanceof Error ? err.message : "Toggle failed.");
    } finally {
      setToggleBusy(false);
    }
  }

  const flaggedDelivery = notifications.find(
    (n) => n.status === "retrying" || n.status === "failed",
  );

  return (
    <ConsoleShell
      page="status"
      fixtureMode={fixtureMode}
      title="Status, Receipts & Enforcement Console"
      description="Inspect lifecycle outcomes, decoupled notification retries, and test live fail-closed /v1/consents/check enforcement."
    >
      <div aria-live="polite" className="sr-only">
        {announcement}
      </div>

      {/* Lifecycle Reference Strip */}
      <section className="lifecycle-strip" aria-label="DPDP consent lifecycle states">
        <div className="lifecycle-card">
          <span className="status-pill status-pill--active">Active</span>
          <p className="mt-1.5 text-xs text-slate-600">OTP / WA / checker verified</p>
        </div>
        <div className="lifecycle-card">
          <span className="status-pill status-pill--flagged">Active (flagged)</span>
          <p className="mt-1.5 text-xs text-slate-600">SMS down; retry queued</p>
        </div>
        <div className="lifecycle-card">
          <span className="status-pill status-pill--pending">Pending</span>
          <p className="mt-1.5 text-xs text-slate-600">Awaiting OTP or checker</p>
        </div>
        <div className="lifecycle-card">
          <span className="status-pill status-pill--expired">Expired</span>
          <p className="mt-1.5 text-xs text-slate-600">Immutable; renew creates new ID</p>
        </div>
        <div className="lifecycle-card">
          <span className="status-pill status-pill--withdrawn">Withdrawn</span>
          <p className="mt-1.5 text-xs text-slate-600">Epoch bumped + erasure queued</p>
        </div>
        <div className="lifecycle-card">
          <span className="status-pill status-pill--failed">Failed</span>
          <p className="mt-1.5 text-xs text-slate-600">3x wrong OTP or 24h timeout</p>
        </div>
      </section>

      {/* Outcome Card */}
      <section className="panel" aria-label="Lifecycle outcome">
        <div className="panel-header">
          <h2 className="panel-title">
            <AlertTriangle className="h-4 w-4 text-amber-600" aria-hidden="true" />
            Outcome Highlight
          </h2>
          <span className="status-pill status-pill--flagged">Active (flagged)</span>
        </div>
        <div className="panel-body">
          {flaggedDelivery ? (
            <div className="warn-banner">
              <strong>
                Consent <span className="mono">{flaggedDelivery.consent_id}</span> — Active
                (flagged)
              </strong>
              <p className="mt-1">
                Consent active. Notification failed, retry queued. Delivery failures never roll back
                an active consent.
              </p>
              <p className="mono text-xs mt-1">
                Channel: {flaggedDelivery.channel.toUpperCase()} · Attempts:{" "}
                {flaggedDelivery.attempts} · Error: {flaggedDelivery.last_error ?? "—"}
              </p>
            </div>
          ) : (
            <div className="info-banner">
              All queued receipt notifications have been delivered. Trigger a simulated SMS outage
              on Screen 1 to inspect <strong>Active (flagged)</strong> behavior.
            </div>
          )}
        </div>
      </section>

      {/* Live Check API Bar */}
      <section className="panel" aria-label="Live enforcement check API">
        <div className="panel-header">
          <h2 className="panel-title">
            <Zap className="h-4 w-4 text-teal-700" aria-hidden="true" />
            Live Check API Enforcement Gate
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="check-principal-input" className="text-xs font-semibold text-slate-600">
              Principal
            </label>
            <input
              id="check-principal-input"
              className="field-input mono w-28 py-1"
              value={checkPrincipal}
              onChange={(e) => setCheckPrincipal(e.target.value)}
            />
            <button
              type="button"
              className={
                service.status === "online" ? "btn btn--danger btn--sm" : "btn btn--teal btn--sm"
              }
              disabled={fixtureMode || toggleBusy}
              onClick={() => void toggleService()}
            >
              <Power className="h-3.5 w-3.5" aria-hidden="true" />
              {service.status === "online"
                ? "Stop consent service"
                : "Start consent service"}
            </button>
          </div>
        </div>
        <div className="panel-body space-y-3">
          <div className="check-grid">
            {CHECK_PURPOSES.map(({ code, label }) => (
              <button
                key={code}
                type="button"
                className="check-tile"
                disabled={fixtureMode || checkingPurpose !== null}
                onClick={() => void runCheck(code)}
              >
                <span className="mono text-xs font-semibold text-slate-900">
                  {checkingPurpose === code ? "Checking..." : code}
                </span>
                <span className="text-[11px] text-slate-500">{label}</span>
              </button>
            ))}
          </div>

          {toggleError && (
            <div className="error-banner" role="alert">
              {toggleError}
            </div>
          )}
          {checkError && (
            <div className="error-banner" role="alert">
              {checkError}
            </div>
          )}

          {checkResult && (
            <div
              className={
                checkResult.envelope.data.allowed ? "success-banner" : "error-banner"
              }
              role="status"
              aria-live="polite"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <strong className="mono">{checkResult.purpose}</strong>{" "}
                  <span
                    className={`status-pill ${
                      checkResult.envelope.data.allowed
                        ? "status-pill--active"
                        : "status-pill--failed"
                    }`}
                  >
                    {checkResult.envelope.data.allowed ? "ALLOWED" : "BLOCKED"}
                  </span>{" "}
                  <span className="mono text-xs">
                    HTTP {checkResult.envelope.httpStatus} · basis={checkResult.envelope.data.basis}
                    {" · "}consent_id={checkResult.envelope.data.consent_id ?? "null"}
                    {" · "}notice={checkResult.envelope.data.notice_version ?? "null"}
                    {checkResult.envelope.data.reason
                      ? ` · reason=${checkResult.envelope.data.reason}`
                      : ""}
                  </span>
                </div>
                <span className="mono text-xs">
                  {formatDateTime(checkResult.envelope.data.checked_at)}
                </span>
              </div>
              <details className="mt-2">
                <summary className="cursor-pointer text-xs font-semibold">Raw JSON response</summary>
                <pre className="code-block mt-1">
                  {JSON.stringify(checkResult.envelope.data, null, 2)}
                </pre>
              </details>
            </div>
          )}

          {checkHistory.length > 0 && (
            <div className="pt-2 border-t border-slate-100">
              <div className="field-label">Recent Check Decisions (this session)</div>
              <div className="flex flex-wrap gap-2">
                {checkHistory.map((item, idx) => (
                  <span
                    key={`${item.purpose}-${item.at}-${idx}`}
                    className={`status-pill mono ${
                      item.allowed ? "status-pill--active" : "status-pill--failed"
                    }`}
                  >
                    {item.purpose}: {item.allowed ? "ALLOW" : "BLOCK"} ({item.httpStatus})
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Receipt & Notification Feed */}
      <section className="panel" aria-label="Receipt and notification feed">
        <div className="panel-header">
          <h2 className="panel-title">
            <ShieldCheck className="h-4 w-4 text-teal-700" aria-hidden="true" />
            Receipts &amp; Channel Delivery Queue
          </h2>
          <button
            type="button"
            className="btn btn--secondary btn--sm"
            onClick={() => void loadNotifications()}
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
        </div>
        {notifError && (
          <div className="error-banner m-3" role="alert">
            {notifError}
          </div>
        )}
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Consent &amp; Channel</th>
                <th>Status</th>
                <th>Validated Receipt Preview</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              {notifications.length === 0 && (
                <tr>
                  <td colSpan={4} className="text-slate-500">
                    No notification deliveries queued yet.
                  </td>
                </tr>
              )}
              {notifications.map((n) => (
                <tr key={n.id}>
                  <td>
                    <div className="mono font-semibold">{n.consent_id}</div>
                    <div className="text-xs uppercase text-slate-600">
                      {n.channel} · attempts: {n.attempts}
                    </div>
                  </td>
                  <td>
                    <span
                      className={`status-pill ${
                        n.status === "sent"
                          ? "status-pill--active"
                          : n.status === "retrying"
                            ? "status-pill--flagged"
                            : "status-pill--failed"
                      }`}
                    >
                      {n.status}
                    </span>
                    {n.last_error && (
                      <div className="text-xs text-red-800 mt-1">{n.last_error}</div>
                    )}
                  </td>
                  <td className="max-w-lg text-xs text-slate-700">{n.receipt_text}</td>
                  <td className="mono text-xs text-slate-500">
                    {formatDateTime(n.updated_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </ConsoleShell>
  );
}
