import { createFileRoute } from "@tanstack/react-router";
import { useCallback, useEffect, useId, useState, type FormEvent } from "react";
import {
  Ban,
  CheckCircle2,
  Eye,
  Lock,
  Plus,
  RefreshCw,
  RotateCcw,
  Scale,
  Search,
  Sparkles,
} from "lucide-react";

import { ConsoleShell } from "@/components/console-shell";
import { useConsentService } from "@/components/service-context";
import {
  ConsentStatusPill,
  channelLabel,
  formatDateOnly,
  formatDateTime,
} from "@/components/status-pill";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  api,
  ApiError,
  isFixtureMode,
  OFFICER_ID,
  type ConsentChannel,
  type ConsentOutcomeResponse,
  type ConsentRecord,
  type NoticeView,
  type PrincipalConsentsResponse,
  type PurposeAdvisorResponse,
  type SupportedLanguage,
  type WithdrawConsentResponse,
} from "@/lib/api";
import { fixturePrincipalConsents, getFixtureNotice } from "@/lib/fixtures";

export const Route = createFileRoute("/")({
  validateSearch: (search: Record<string, unknown>): { fixture?: "1" } =>
    search["fixture"] === "1" ? { fixture: "1" } : {},
  component: CustomerConsentHub,
});

interface ServiceOption {
  code: string;
  label: string;
  category: "Consent Required" | "Notice Only";
  allowedModes: ConsentChannel[];
  note?: string;
}

const SERVICE_CATALOG: ServiceOption[] = [
  {
    code: "CREDIT_BUREAU_ENQUIRY",
    label: "Credit bureau enquiry",
    category: "Consent Required",
    allowedModes: ["otp", "whatsapp", "print_handover"],
  },
  {
    code: "MARKETING_WHATSAPP",
    label: "WhatsApp promotional offers",
    category: "Consent Required",
    allowedModes: ["otp", "whatsapp", "print_handover"],
  },
  {
    code: "CO_LENDING_SHARING",
    label: "Co-lending partner data sharing",
    category: "Consent Required",
    allowedModes: ["otp", "print_handover"],
  },
  {
    code: "ACCOUNT_INSIGHTS",
    label: "Personalized financial insights",
    category: "Consent Required",
    allowedModes: ["otp", "whatsapp", "print_handover"],
  },
  {
    code: "AEPS_BIOMETRIC",
    label: "AEPS biometric verification",
    category: "Consent Required",
    allowedModes: ["print_handover"],
    note: "Special category: Print in branch required.",
  },
  {
    code: "MINOR_SAVINGS",
    label: "Minor savings account consent",
    category: "Consent Required",
    allowedModes: ["print_guardian_otp"],
    note: "DPDP Sec. 9 / Rule 10: Print + Verifiable Guardian OTP required.",
  },
  {
    code: "ACCOUNT_KYC",
    label: "Account opening & KYC (RBI / PMLA)",
    category: "Notice Only",
    allowedModes: [],
  },
  {
    code: "AML_SCREENING",
    label: "AML screening & regulatory reporting",
    category: "Notice Only",
    allowedModes: [],
  },
  {
    code: "TXN_PROCESSING",
    label: "Transaction processing",
    category: "Notice Only",
    allowedModes: [],
  },
];

const DEMO_CUSTOMERS = [
  { cif: "100234", name: "Amardeep", initials: "AR", tag: "EN · Flagged" },
  { cif: "100235", name: "Priya K.", initials: "PK", tag: "KN · AEPS" },
  { cif: "100236", name: "Rohan D.", initials: "RD", tag: "HI · Hold" },
  { cif: "100237", name: "Aarav N.", initials: "AN", tag: "Minor" },
] as const;

type LedgerFilter = "all" | "active" | "flagged" | "pending" | "expired" | "withdrawn";

function CustomerConsentHub() {
  const search = Route.useSearch();
  const fixtureMode = isFixtureMode(search);
  const service = useConsentService();

  const [cifInput, setCifInput] = useState("100234");
  const [activeCif, setActiveCif] = useState("100234");
  const [ledgerFilter, setLedgerFilter] = useState<LedgerFilter>("all");
  const [hub, setHub] = useState<PrincipalConsentsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [liveAnnouncement, setLiveAnnouncement] = useState<string>("");
  const [withdrawBanner, setWithdrawBanner] = useState<WithdrawConsentResponse | null>(null);
  const [lastOutcome, setLastOutcome] = useState<ConsentOutcomeResponse | null>(null);
  const [busyConsentId, setBusyConsentId] = useState<string | null>(null);

  // Details Drawer
  const [detailsConsent, setDetailsConsent] = useState<ConsentRecord | null>(null);
  const [detailsNotice, setDetailsNotice] = useState<NoticeView | null>(null);
  const [detailsError, setDetailsError] = useState<string | null>(null);

  // Initiate Modal
  const [initiateOpen, setInitiateOpen] = useState(false);
  const [supersedesId, setSupersedesId] = useState<string | null>(null);
  const [selectedPurpose, setSelectedPurpose] = useState("CREDIT_BUREAU_ENQUIRY");
  const [noticeLang, setNoticeLang] = useState<SupportedLanguage>("en");
  const [modalNotice, setModalNotice] = useState<NoticeView | null>(null);
  const [modalNoticeError, setModalNoticeError] = useState<string | null>(null);
  const [explicitChecked, setExplicitChecked] = useState(false);
  const [channel, setChannel] = useState<ConsentChannel>("otp");
  const [printFileName, setPrintFileName] = useState("");
  const [waInitiatedBy, setWaInitiatedBy] = useState<"customer" | "staff">("customer");
  const [waReplyText, setWaReplyText] = useState("YES");
  const [waSimulateTimeout, setWaSimulateTimeout] = useState(false);
  const [simulateSmsFailure, setSimulateSmsFailure] = useState(false);
  const [submittingInitiate, setSubmittingInitiate] = useState(false);
  const [initiateError, setInitiateError] = useState<string | null>(null);
  const [pendingOtpConsentId, setPendingOtpConsentId] = useState<string | null>(null);
  const [otpCode, setOtpCode] = useState("");
  const [otpFeedback, setOtpFeedback] = useState<string | null>(null);

  // AI Assist Drawer
  const [aiOpen, setAiOpen] = useState(false);
  const [aiQuery, setAiQuery] = useState(
    "Summarize active consents and advise if co-lending data sharing needs escalation.",
  );
  const [aiLoading, setAiLoading] = useState(false);
  const [aiResult, setAiResult] = useState<PurposeAdvisorResponse | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const noticeTextId = useId();
  const checkboxId = useId();
  const cifInputId = useId();
  const purposeSelectId = useId();
  const langSelectId = useId();
  const channelSelectId = useId();
  const otpInputId = useId();
  const printFileId = useId();
  const aiQueryId = useId();

  const selectedService =
    SERVICE_CATALOG.find((item) => item.code === selectedPurpose) ?? SERVICE_CATALOG[0]!;

  const loadHub = useCallback(
    async (cif: string) => {
      setLoading(true);
      setErrorMessage(null);
      if (fixtureMode) {
        setHub(fixturePrincipalConsents);
        setLoading(false);
        return;
      }
      try {
        const data = await api.principalConsents(cif);
        setHub(data);
        setLiveAnnouncement(`Loaded ${data.consents.length} consents for customer ${cif}.`);
      } catch (err) {
        setHub(null);
        service.reportError(err);
        const msg = err instanceof Error ? err.message : "Failed to load customer consents.";
        setErrorMessage(msg);
      } finally {
        setLoading(false);
      }
    },
    [fixtureMode, service],
  );

  useEffect(() => {
    void loadHub(activeCif);
  }, [activeCif, loadHub]);

  useEffect(() => {
    if (!initiateOpen) return;
    if (selectedService.category === "Notice Only") {
      setModalNotice(null);
      setModalNoticeError(null);
      return;
    }
    if (!selectedService.allowedModes.includes(channel)) {
      const next = selectedService.allowedModes[0];
      if (next) setChannel(next);
    }
    let cancelled = false;
    setModalNoticeError(null);
    if (fixtureMode) {
      setModalNotice(getFixtureNotice(selectedPurpose, noticeLang));
      return;
    }
    api
      .currentNotice(selectedPurpose, noticeLang)
      .then((n) => {
        if (!cancelled) setModalNotice(n);
      })
      .catch((err) => {
        if (!cancelled) {
          service.reportError(err);
          setModalNotice(null);
          setModalNoticeError(
            err instanceof Error ? err.message : "Unable to fetch versioned notice.",
          );
        }
      });
    return () => {
      cancelled = true;
    };
  }, [channel, fixtureMode, initiateOpen, noticeLang, selectedPurpose, selectedService, service]);

  function openInitiateModal(options?: { purposeCode?: string; supersedes?: string }) {
    setSupersedesId(options?.supersedes ?? null);
    setSelectedPurpose(options?.purposeCode ?? "CREDIT_BUREAU_ENQUIRY");
    setExplicitChecked(false);
    setInitiateError(null);
    setPendingOtpConsentId(null);
    setOtpCode("");
    setOtpFeedback(null);
    setPrintFileName("");
    setSimulateSmsFailure(false);
    setWaSimulateTimeout(false);
    setWaInitiatedBy("customer");
    setWaReplyText("YES");
    setInitiateOpen(true);
  }

  async function openDetails(consent: ConsentRecord) {
    setDetailsConsent(consent);
    setDetailsNotice(null);
    setDetailsError(null);
    if (fixtureMode) {
      setDetailsNotice(getFixtureNotice(consent.purpose_code, "en"));
      return;
    }
    try {
      const notice = await api.currentNotice(consent.purpose_code, hub?.principal.language ?? "en");
      setDetailsNotice(notice);
    } catch (err) {
      service.reportError(err);
      setDetailsError(err instanceof Error ? err.message : "Could not load notice details.");
    }
  }

  async function handleWithdraw(consent: ConsentRecord) {
    if (fixtureMode) return;
    setBusyConsentId(consent.id);
    setErrorMessage(null);
    setWithdrawBanner(null);
    try {
      const result = await api.withdrawConsent(consent.id, {
        actor: OFFICER_ID,
        reason: "Customer requested withdrawal from Consent Hub",
      });
      setWithdrawBanner(result);
      setLiveAnnouncement(
        `Consent ${consent.id} withdrawn. Cache epoch bumped to ${result.new_cache_epoch}.`,
      );
      await loadHub(activeCif);
    } catch (err) {
      service.reportError(err);
      setErrorMessage(err instanceof Error ? err.message : "Withdrawal failed.");
    } finally {
      setBusyConsentId(null);
    }
  }

  async function handleApprove(consent: ConsentRecord) {
    if (fixtureMode) return;
    setBusyConsentId(consent.id);
    setErrorMessage(null);
    try {
      const outcome = await api.approveConsent(consent.id, {
        checker_id: OFFICER_ID,
        remarks: "Signed print handover verified by checker",
      });
      setLastOutcome(outcome);
      setLiveAnnouncement(`Consent ${consent.id} approved and is now ${outcome.outcome_label}.`);
      await loadHub(activeCif);
    } catch (err) {
      service.reportError(err);
      setErrorMessage(err instanceof Error ? err.message : "Approval failed.");
    } finally {
      setBusyConsentId(null);
    }
  }

  async function handleInitiateSubmit(event: FormEvent) {
    event.preventDefault();
    if (fixtureMode || !hub || !modalNotice) return;
    if (selectedService.category === "Notice Only") return;
    if (!explicitChecked) {
      setInitiateError("Tick the explicit consent box after reviewing the notice.");
      return;
    }

    setSubmittingInitiate(true);
    setInitiateError(null);
    setOtpFeedback(null);
    try {
      const payload = {
        principal_id: hub.principal.id,
        purpose_code: selectedPurpose,
        notice_id: modalNotice.id,
        channel,
        explicit_consent_checked: true as const,
        supersedes_consent_id: supersedesId,
        ...(channel === "print_handover" && printFileName
          ? { proof_ref: printFileName }
          : {}),
        ...(channel === "whatsapp"
          ? {
              initiated_by: waInitiatedBy,
              reply_text: waReplyText,
              sent_at: waSimulateTimeout
                ? new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString()
                : new Date().toISOString(),
              simulate_sms_failure: simulateSmsFailure,
            }
          : {}),
      };
      const outcome = await api.createConsent(payload);
      setLastOutcome(outcome);
      setLiveAnnouncement(
        `Consent ${outcome.consent.id} status: ${outcome.outcome_label}.`,
      );
      await loadHub(activeCif);

      if (channel === "otp" || channel === "print_guardian_otp") {
        setPendingOtpConsentId(outcome.consent.id);
        setOtpFeedback(
          `OTP challenge created for ${outcome.consent.id}. Enter the 6-digit code (5-min expiry, max 3 attempts).`,
        );
      } else {
        setInitiateOpen(false);
      }
    } catch (err) {
      service.reportError(err);
      const msg =
        err instanceof ApiError
          ? `${err.message} (${err.code})`
          : err instanceof Error
            ? err.message
            : "Consent initiation failed.";
      setInitiateError(msg);
      setLiveAnnouncement(`Consent initiation error: ${msg}`);
    } finally {
      setSubmittingInitiate(false);
    }
  }

  async function handleVerifyOtp(event: FormEvent) {
    event.preventDefault();
    if (!pendingOtpConsentId || fixtureMode) return;
    setSubmittingInitiate(true);
    setInitiateError(null);
    try {
      const outcome = await api.verifyOtp(pendingOtpConsentId, {
        otp_code: otpCode.trim(),
        simulate_sms_failure: simulateSmsFailure,
      });
      setLastOutcome(outcome);
      setOtpFeedback(`OTP outcome: ${outcome.outcome_label} (${outcome.notification_status}).`);
      setLiveAnnouncement(`OTP verification result: ${outcome.outcome_label}.`);
      await loadHub(activeCif);
      if (outcome.consent.status === "active" || outcome.consent.status === "failed" || outcome.consent.status === "expired") {
        setPendingOtpConsentId(null);
        setInitiateOpen(false);
      }
    } catch (err) {
      service.reportError(err);
      const msg =
        err instanceof ApiError
          ? `${err.message} (${err.code})`
          : err instanceof Error
            ? err.message
            : "OTP verification failed.";
      setInitiateError(msg);
      setOtpFeedback(msg);
      setLiveAnnouncement(`OTP verification error: ${msg}`);
    } finally {
      setSubmittingInitiate(false);
    }
  }

  async function handleAiAssist(event: FormEvent) {
    event.preventDefault();
    if (fixtureMode || !hub) return;
    setAiLoading(true);
    setAiError(null);
    try {
      const result = await api.aiAssist({
        principal_id: hub.principal.id,
        query: aiQuery,
      });
      setAiResult(result);
    } catch (err) {
      service.reportError(err);
      setAiError(err instanceof Error ? err.message : "AI Assist request failed.");
    } finally {
      setAiLoading(false);
    }
  }

  return (
    <ConsoleShell
      page="consents"
      fixtureMode={fixtureMode}
      title="Customer Consent Hub"
      description="Inspect active, pending, expired, and withdrawn consents with statutory obligations strictly separated."
    >
      <div aria-live="polite" className="sr-only">
        {liveAnnouncement}
      </div>

      {/* Quick-Switch Demo Personas & Lookup */}
      <section className="panel" aria-label="Customer lookup">
        <div className="panel-body flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-2">
            <span className="field-label">Quick Switch Customer</span>
            <div className="customer-switcher">
              {DEMO_CUSTOMERS.map((cust) => (
                <button
                  key={cust.cif}
                  type="button"
                  disabled={fixtureMode && cust.cif !== "100234"}
                  className={
                    activeCif === cust.cif
                      ? "customer-chip customer-chip--active"
                      : "customer-chip"
                  }
                  onClick={() => {
                    setCifInput(cust.cif);
                    setActiveCif(cust.cif);
                    setLedgerFilter("all");
                  }}
                >
                  <span className="customer-chip-avatar" aria-hidden="true">
                    {cust.initials}
                  </span>
                  <span className="text-left leading-tight">
                    <span className="block font-semibold text-slate-900">{cust.name}</span>
                    <span className="mono block text-[10px] text-slate-500">
                      {cust.cif} · {cust.tag}
                    </span>
                  </span>
                </button>
              ))}
            </div>
          </div>

          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              setActiveCif(cifInput.trim() || "100234");
              setLedgerFilter("all");
            }}
          >
            <div>
              <label htmlFor={cifInputId} className="field-label">
                Lookup CIF / ID
              </label>
              <input
                id={cifInputId}
                className="field-input mono w-36"
                value={cifInput}
                onChange={(e) => setCifInput(e.target.value)}
                placeholder="100234"
              />
            </div>
            <button type="submit" className="btn btn--secondary">
              <Search className="h-3.5 w-3.5" aria-hidden="true" />
              Lookup
            </button>
          </form>
        </div>
      </section>

      {/* Hero Customer Summary Card */}
      {hub && (() => {
        const persona = DEMO_CUSTOMERS.find((c) => c.cif === hub.principal.cbs_customer_id);
        const total = Math.max(
          1,
          hub.principal.counts.active +
            hub.principal.counts.pending +
            hub.principal.counts.expired +
            hub.principal.counts.withdrawn,
        );
        return (
          <section className="hero-card" aria-label="Selected customer summary">
            <div className="hero-inner">
              <div className="flex items-center gap-3.5">
                <div className="hero-avatar" aria-hidden="true">
                  {persona?.initials ?? hub.principal.cbs_customer_id.slice(-2)}
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-lg font-bold tracking-tight text-white">
                      {persona?.name ?? `Customer ${hub.principal.cbs_customer_id}`}
                    </h2>
                    <span className="hero-meta-pill mono">
                      CIF {hub.principal.cbs_customer_id}
                    </span>
                    {hub.principal.is_minor && (
                      <span className="hero-meta-pill" style={{ borderColor: "#fcd34d", color: "#fde68a" }}>
                        Minor · Guardian Required
                      </span>
                    )}
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-2">
                    <span className="hero-meta-pill mono">{hub.principal.masked_mobile}</span>
                    <span className="hero-meta-pill">
                      Language: {hub.principal.language.toUpperCase()}
                    </span>
                    <span className="hero-meta-pill">
                      KYC: {hub.principal.kyc_status}
                    </span>
                    <span className="hero-meta-pill mono">
                      cache_epoch={hub.principal.cache_epoch}
                    </span>
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  className="btn hero-btn-ghost"
                  disabled={!hub || fixtureMode}
                  onClick={() => setAiOpen(true)}
                >
                  <Sparkles className="h-3.5 w-3.5 text-teal-300" aria-hidden="true" />
                  AI Assist
                </button>
                <button
                  type="button"
                  className="btn hero-btn-primary"
                  disabled={!hub || fixtureMode}
                  onClick={() => openInitiateModal()}
                >
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                  Initiate Consent
                </button>
              </div>
            </div>

            <div className="consent-bar" aria-label="Consent status composition bar">
              <div
                style={{
                  width: `${(hub.principal.counts.active / total) * 100}%`,
                  background: "#34d399",
                }}
              />
              <div
                style={{
                  width: `${(hub.principal.counts.pending / total) * 100}%`,
                  background: "#60a5fa",
                }}
              />
              <div
                style={{
                  width: `${(hub.principal.counts.expired / total) * 100}%`,
                  background: "#94a3b8",
                }}
              />
              <div
                style={{
                  width: `${(hub.principal.counts.withdrawn / total) * 100}%`,
                  background: "#475569",
                }}
              />
            </div>
          </section>
        );
      })()}

      {hub && (
        <section className="kpi-grid" aria-label="Consent status summary">
          <div className="kpi-card kpi-card--active">
            <span className="kpi-label">Active Consents</span>
            <span className="kpi-value">{hub.principal.counts.active}</span>
          </div>
          <div className="kpi-card kpi-card--pending">
            <span className="kpi-label">Pending Approval / OTP</span>
            <span className="kpi-value">{hub.principal.counts.pending}</span>
          </div>
          <div className="kpi-card kpi-card--expired">
            <span className="kpi-label">Expired (Immutable)</span>
            <span className="kpi-value">{hub.principal.counts.expired}</span>
          </div>
          <div className="kpi-card kpi-card--withdrawn">
            <span className="kpi-label">Withdrawn</span>
            <span className="kpi-value">{hub.principal.counts.withdrawn}</span>
          </div>
        </section>
      )}

      {errorMessage && (
        <div className="error-banner" role="alert">
          <strong>Request failed:</strong> {errorMessage}
        </div>
      )}

      {withdrawBanner && (
        <section className="info-banner" role="status" aria-live="polite">
          <div className="flex items-start justify-between gap-4">
            <div>
              <strong>
                Consent <span className="mono">{withdrawBanner.consent.id}</span> withdrawn (epoch{" "}
                <span className="mono">{withdrawBanner.new_cache_epoch}</span> · erasure task{" "}
                <span className="mono">{withdrawBanner.erasure_task_id}</span>)
              </strong>
              <p className="mt-1">
                <strong>What stopped:</strong> {withdrawBanner.stopped_summary}
              </p>
              <p className="mt-1">
                <strong>What continues under law:</strong> {withdrawBanner.continuing_summary}
              </p>
            </div>
            <button
              type="button"
              className="btn btn--secondary btn--sm"
              onClick={() => setWithdrawBanner(null)}
            >
              Dismiss
            </button>
          </div>
        </section>
      )}

      {lastOutcome && (
        <section
          className={
            lastOutcome.consent.notification_flagged ? "warn-banner" : "info-banner"
          }
          role="status"
          aria-live="polite"
        >
          <div className="flex items-start justify-between gap-4">
            <div>
              <strong>
                Outcome for <span className="mono">{lastOutcome.consent.id}</span>:{" "}
                {lastOutcome.outcome_label}
              </strong>
              {lastOutcome.consent.notification_flagged && (
                <p className="mt-1">
                  Consent active. Notification failed, retry queued (status:{" "}
                  <span className="mono">{lastOutcome.notification_status}</span>).
                </p>
              )}
            </div>
            <button
              type="button"
              className="btn btn--secondary btn--sm"
              onClick={() => setLastOutcome(null)}
            >
              Dismiss
            </button>
          </div>
        </section>
      )}

      {/* Consent Ledger Table */}
      <section className="panel" aria-label="Consent ledger">
        <div className="panel-header">
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="panel-title">Consent Ledger</h2>
            <div className="flex flex-wrap gap-1" role="group" aria-label="Filter consents by status">
              {(
                [
                  ["all", "All"],
                  ["active", "Active"],
                  ["flagged", "Flagged"],
                  ["pending", "Pending"],
                  ["expired", "Expired"],
                  ["withdrawn", "Withdrawn"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  className={
                    ledgerFilter === key ? "filter-pill filter-pill--active" : "filter-pill"
                  }
                  onClick={() => setLedgerFilter(key)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          <button
            type="button"
            className="btn btn--secondary btn--sm"
            onClick={() => void loadHub(activeCif)}
            disabled={loading}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Purpose</th>
                <th>Status</th>
                <th>Valid Dates</th>
                <th>Mode &amp; Notice</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {!hub && !loading && (
                <tr>
                  <td colSpan={5} className="text-slate-500">
                    No live consent records loaded. Verify the API is running or pass{" "}
                    <code className="mono">?fixture=1</code> for offline preview.
                  </td>
                </tr>
              )}
              {hub?.consents
                .filter((c) => {
                  if (ledgerFilter === "all") return true;
                  if (ledgerFilter === "flagged") return c.status === "active" && c.notification_flagged;
                  return c.status === ledgerFilter;
                })
                .map((consent) => (
                <tr
                  key={consent.id}
                  className={
                    consent.status === "active" && consent.notification_flagged
                      ? "row-flagged"
                      : undefined
                  }
                >
                  <td>
                    <div className="font-semibold text-slate-900">{consent.purpose_title}</div>
                    <div className="mono text-xs text-slate-500">
                      {consent.id} · {consent.purpose_code}
                      {consent.supersedes_consent_id && (
                        <> · renews {consent.supersedes_consent_id}</>
                      )}
                    </div>
                  </td>
                  <td>
                    <ConsentStatusPill
                      status={consent.status}
                      notificationFlagged={consent.notification_flagged}
                    />
                    {consent.status === "active" && consent.notification_flagged && (
                      <div className="mt-1 text-xs text-amber-800">
                        Notification failed, retry queued.
                      </div>
                    )}
                  </td>
                  <td className="mono text-xs text-slate-700">
                    <div>Granted: {formatDateOnly(consent.granted_at)}</div>
                    <div>Expires: {formatDateOnly(consent.expires_at)}</div>
                    {consent.withdrawn_at && (
                      <div>Withdrawn: {formatDateOnly(consent.withdrawn_at)}</div>
                    )}
                  </td>
                  <td className="text-xs">
                    <div className="font-medium text-slate-800">
                      {channelLabel(consent.channel)}
                    </div>
                    <div className="mono text-slate-500">{consent.notice_version}</div>
                  </td>
                  <td>
                    <div className="flex flex-wrap gap-1.5">
                      {consent.status === "active" && (
                        <button
                          type="button"
                          className="btn btn--danger btn--sm"
                          disabled={fixtureMode || busyConsentId === consent.id}
                          onClick={() => void handleWithdraw(consent)}
                        >
                          <Ban className="h-3 w-3" aria-hidden="true" />
                          Withdraw
                        </button>
                      )}
                      {consent.status === "pending" && consent.channel === "print_handover" && (
                        <button
                          type="button"
                          className="btn btn--primary btn--sm"
                          disabled={fixtureMode || busyConsentId === consent.id}
                          onClick={() => void handleApprove(consent)}
                        >
                          <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                          Approve
                        </button>
                      )}
                      {consent.status === "expired" && (
                        <button
                          type="button"
                          className="btn btn--secondary btn--sm"
                          disabled={fixtureMode}
                          onClick={() =>
                            openInitiateModal({
                              purposeCode: consent.purpose_code,
                              supersedes: consent.id,
                            })
                          }
                        >
                          <RotateCcw className="h-3 w-3" aria-hidden="true" />
                          Renew
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn--secondary btn--sm"
                        onClick={() => void openDetails(consent)}
                      >
                        <Eye className="h-3 w-3" aria-hidden="true" />
                        Details
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Notice-Only Strip */}
      <section className="notice-strip" aria-label="Legal obligations notice-only strip">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="panel-title">
            <Scale className="h-4 w-4 text-slate-600" aria-hidden="true" />
            Notice-Only — Statutory Legal Obligations
          </h2>
          <span className="status-pill status-pill--withdrawn">
            <Lock className="h-3 w-3" aria-hidden="true" />
            No Withdraw Action
          </span>
        </div>
        <div className="notice-strip-grid">
          {(hub?.notice_only_items ?? []).map((item) => (
            <article key={item.purpose_code} className="notice-only-card">
              <div className="flex items-start justify-between gap-2">
                <div className="font-semibold text-slate-900">{item.title}</div>
                <Lock className="h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
              </div>
              <div className="hash-pill mt-1.5">{item.law_ref}</div>
              <p className="text-xs text-slate-600 mt-2">{item.description}</p>
            </article>
          ))}
        </div>
      </section>

      {/* Initiate Consent Modal */}
      <Dialog open={initiateOpen} onOpenChange={setInitiateOpen}>
        <DialogContent className="max-w-xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {supersedesId
                ? `Renew Consent (supersedes ${supersedesId})`
                : "Initiate New Consent"}
            </DialogTitle>
            <DialogDescription>
              Notice is rendered from the server before consent capture. Expired rows are never
              mutated; renewal creates a new consent ID.
            </DialogDescription>
          </DialogHeader>

          {!pendingOtpConsentId ? (
            <form onSubmit={(e) => void handleInitiateSubmit(e)} className="space-y-4">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor={purposeSelectId} className="field-label">
                    Service / Purpose
                  </label>
                  <select
                    id={purposeSelectId}
                    className="field-select"
                    value={selectedPurpose}
                    onChange={(e) => {
                      setSelectedPurpose(e.target.value);
                      setExplicitChecked(false);
                    }}
                  >
                    {SERVICE_CATALOG.map((svc) => (
                      <option key={svc.code} value={svc.code}>
                        [{svc.category}] {svc.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor={langSelectId} className="field-label">
                    Notice Language
                  </label>
                  <select
                    id={langSelectId}
                    className="field-select"
                    value={noticeLang}
                    onChange={(e) => setNoticeLang(e.target.value as SupportedLanguage)}
                  >
                    <option value="en">English</option>
                    <option value="kn">Kannada</option>
                    <option value="hi">Hindi</option>
                  </select>
                </div>
              </div>

              {selectedService.category === "Notice Only" ? (
                <div className="warn-banner">
                  <strong>Notice Only:</strong> This purpose is governed by statutory legal
                  obligation and does not collect withdrawable consent.
                </div>
              ) : (
                <>
                  {selectedService.note && (
                    <div className="info-banner text-xs">{selectedService.note}</div>
                  )}

                  <div className="rounded border border-slate-200 bg-slate-50 p-3">
                    <div className="flex items-center justify-between text-xs text-slate-500">
                      <span>
                        Versioned Notice:{" "}
                        <strong className="mono">{modalNotice?.version ?? "Loading..."}</strong>
                      </span>
                      <span className="mono">
                        {modalNotice?.content_hash
                          ? `${modalNotice.content_hash.slice(0, 16)}…`
                          : ""}
                      </span>
                    </div>
                    <p id={noticeTextId} className="mt-2 text-sm text-slate-800">
                      {modalNotice?.content ?? modalNoticeError ?? "Fetching notice from API..."}
                    </p>
                  </div>

                  <div className="flex items-start gap-2">
                    <input
                      id={checkboxId}
                      type="checkbox"
                      className="mt-1 h-4 w-4"
                      checked={explicitChecked}
                      aria-describedby={noticeTextId}
                      onChange={(e) => setExplicitChecked(e.target.checked)}
                    />
                    <label htmlFor={checkboxId} className="text-sm text-slate-900">
                      I consent to this specific purpose.
                    </label>
                  </div>

                  <div>
                    <label htmlFor={channelSelectId} className="field-label">
                      Verification Channel
                    </label>
                    <select
                      id={channelSelectId}
                      className="field-select"
                      value={channel}
                      onChange={(e) => setChannel(e.target.value as ConsentChannel)}
                    >
                      {selectedService.allowedModes.map((mode) => (
                        <option key={mode} value={mode}>
                          {channelLabel(mode)}
                        </option>
                      ))}
                    </select>
                  </div>

                  {channel === "print_handover" && (
                    <div>
                      <label htmlFor={printFileId} className="field-label">
                        Signed Form Reference (creates Pending until checker approves)
                      </label>
                      <input
                        id={printFileId}
                        type="file"
                        className="field-input"
                        onChange={(e) => setPrintFileName(e.target.files?.[0]?.name ?? "")}
                      />
                    </div>
                  )}

                  {channel === "whatsapp" && (
                    <div className="space-y-2 rounded border border-slate-200 p-3 text-sm">
                      <div className="font-semibold text-slate-800">
                        WhatsApp Reply Simulator
                      </div>
                      <div className="grid grid-cols-2 gap-2">
                        <div>
                          <label htmlFor="wa-initiator" className="field-label">
                            Initiated By
                          </label>
                          <select
                            id="wa-initiator"
                            className="field-select"
                            value={waInitiatedBy}
                            onChange={(e) =>
                              setWaInitiatedBy(e.target.value as "customer" | "staff")
                            }
                          >
                            <option value="customer">Customer reply</option>
                            <option value="staff">Staff (rejected by policy)</option>
                          </select>
                        </div>
                        <div>
                          <label htmlFor="wa-reply" className="field-label">
                            Reply Text
                          </label>
                          <input
                            id="wa-reply"
                            className="field-input"
                            value={waReplyText}
                            onChange={(e) => setWaReplyText(e.target.value)}
                          />
                        </div>
                      </div>
                      <label className="flex items-center gap-2 text-xs text-slate-700">
                        <input
                          type="checkbox"
                          checked={waSimulateTimeout}
                          onChange={(e) => setWaSimulateTimeout(e.target.checked)}
                        />
                        Simulate 24h timeout (returns Failed)
                      </label>
                    </div>
                  )}

                  <label className="flex items-center gap-2 text-xs text-slate-700">
                    <input
                      type="checkbox"
                      checked={simulateSmsFailure}
                      onChange={(e) => setSimulateSmsFailure(e.target.checked)}
                    />
                    UAT: Simulate SMS gateway outage (keeps consent Active (flagged))
                  </label>
                </>
              )}

              {initiateError && (
                <div className="error-banner" role="alert" aria-live="polite">
                  {initiateError}
                </div>
              )}

              <DialogFooter>
                <button
                  type="button"
                  className="btn btn--secondary"
                  onClick={() => setInitiateOpen(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn--primary"
                  disabled={
                    submittingInitiate ||
                    selectedService.category === "Notice Only" ||
                    !modalNotice ||
                    !explicitChecked
                  }
                >
                  {submittingInitiate ? "Submitting..." : "Submit Consent"}
                </button>
              </DialogFooter>
            </form>
          ) : (
            <form onSubmit={(e) => void handleVerifyOtp(e)} className="space-y-4">
              <div className="info-banner" aria-live="polite">
                {otpFeedback}
              </div>
              <div>
                <label htmlFor={otpInputId} className="field-label">
                  6-digit OTP Code (set DEMO_OTP_CODE=123456 in UAT if desired)
                </label>
                <input
                  id={otpInputId}
                  className="field-input mono"
                  inputMode="numeric"
                  maxLength={6}
                  pattern="[0-9]{6}"
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value)}
                  placeholder="123456"
                  required
                />
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={simulateSmsFailure}
                  onChange={(e) => setSimulateSmsFailure(e.target.checked)}
                />
                Simulate SMS gateway failure after OTP verify (Active (flagged))
              </label>
              {initiateError && (
                <div className="error-banner" role="alert" aria-live="polite">
                  {initiateError}
                </div>
              )}
              <DialogFooter>
                <button
                  type="button"
                  className="btn btn--secondary"
                  onClick={() => {
                    setPendingOtpConsentId(null);
                    setInitiateOpen(false);
                  }}
                >
                  Close
                </button>
                <button type="submit" className="btn btn--primary" disabled={submittingInitiate}>
                  {submittingInitiate ? "Verifying..." : "Verify OTP"}
                </button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>

      {/* Details Slide-over Drawer */}
      <Sheet open={detailsConsent !== null} onOpenChange={(open) => !open && setDetailsConsent(null)}>
        <SheetContent className="overflow-y-auto sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>Consent Details</SheetTitle>
            <SheetDescription>
              Server-provided consent provenance, versioned notice text, and content hash.
            </SheetDescription>
          </SheetHeader>
          {detailsConsent && (
            <div className="mt-4 space-y-4 text-sm">
              <div className="flex items-center justify-between">
                <span className="mono font-semibold">{detailsConsent.id}</span>
                <ConsentStatusPill
                  status={detailsConsent.status}
                  notificationFlagged={detailsConsent.notification_flagged}
                />
              </div>
              <dl className="grid grid-cols-2 gap-2 rounded border border-slate-200 p-3 text-xs">
                <div>
                  <dt className="text-slate-500">Purpose</dt>
                  <dd className="font-medium text-slate-900">{detailsConsent.purpose_title}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Channel</dt>
                  <dd>{channelLabel(detailsConsent.channel)}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Notice Version</dt>
                  <dd className="mono">{detailsConsent.notice_version}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Source</dt>
                  <dd className="mono">{detailsConsent.source}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Granted</dt>
                  <dd className="mono">{formatDateTime(detailsConsent.granted_at)}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Expires</dt>
                  <dd className="mono">{formatDateTime(detailsConsent.expires_at)}</dd>
                </div>
              </dl>
              <div>
                <h3 className="field-label">Versioned Notice Text</h3>
                <p className="rounded border border-slate-200 bg-slate-50 p-3 text-xs text-slate-800">
                  {detailsNotice?.content ?? detailsError ?? "Loading notice..."}
                </p>
              </div>
              <div>
                <h3 className="field-label">Notice content_hash (SHA-256)</h3>
                <div className="code-block">{detailsNotice?.content_hash ?? "—"}</div>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>

      {/* AI Assist Slide-over Drawer */}
      <Sheet open={aiOpen} onOpenChange={setAiOpen}>
        <SheetContent className="overflow-y-auto sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>AI Assist &amp; Purpose Advisor</SheetTitle>
            <SheetDescription>
              Pre-LLM PII masking and deterministic escalation guard run on the server.
            </SheetDescription>
          </SheetHeader>
          <form onSubmit={(e) => void handleAiAssist(e)} className="mt-4 space-y-3">
            <div>
              <label htmlFor={aiQueryId} className="field-label">
                Officer Query
              </label>
              <textarea
                id={aiQueryId}
                rows={4}
                className="field-textarea"
                value={aiQuery}
                onChange={(e) => setAiQuery(e.target.value)}
              />
            </div>
            <button type="submit" className="btn btn--primary" disabled={aiLoading || fixtureMode}>
              {aiLoading ? "Analyzing..." : "Ask Purpose Advisor"}
            </button>
          </form>

          {aiError && (
            <div className="error-banner mt-4" role="alert">
              {aiError}
            </div>
          )}

          {aiResult && (
            <div className="mt-4 space-y-2 rounded border border-slate-200 p-3 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="status-pill status-pill--pending">{aiResult.decision}</span>
                <span className="status-pill status-pill--withdrawn">{aiResult.mode}</span>
                {aiResult.escalate && (
                  <span className="status-pill status-pill--flagged">Escalate to DPO</span>
                )}
              </div>
              <p className="text-slate-800">{aiResult.reason}</p>
              <div className="mono text-xs text-slate-600">
                Confidence: {aiResult.confidence} · PII redactions: {aiResult.pii_redactions}
                {aiResult.escalated_keywords.length > 0 &&
                  ` · Triggered: ${aiResult.escalated_keywords.join(", ")}`}
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </ConsoleShell>
  );
}
