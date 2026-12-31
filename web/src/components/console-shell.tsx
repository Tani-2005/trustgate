import type { ReactNode } from "react";
import { Link } from "@tanstack/react-router";

import { useConsentService } from "@/components/service-context";
import { API_BASE_URL, OFFICER_ID, TENANT_ID } from "@/lib/api";

export type ConsolePage = "consents" | "status" | "ops";

interface ConsoleShellProps {
  page: ConsolePage;
  fixtureMode: boolean;
  title: string;
  description: string;
  children: ReactNode;
}

export function ConsoleShell({
  page,
  fixtureMode,
  title,
  description,
  children,
}: ConsoleShellProps) {
  const service = useConsentService();
  const serviceOnline = service.status === "online";
  const fixtureSearch: { fixture?: "1" } = fixtureMode ? { fixture: "1" } : {};

  return (
    <div className="console-frame">
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <header className="console-header">
        <div className="console-topline">
          <div className="brand-lockup" aria-label="TrustGate consent management console">
            <span className="brand-mark" aria-hidden="true">TG</span>
            <div>
              <span className="brand-name">TrustGate</span>
              <span className="brand-caption">DPDP Consent Operations</span>
            </div>
          </div>
          <div className="operator-context" aria-label="Current operator and tenant">
            <span className="context-chip">
              <span>Tenant</span>
              <strong className="mono">{TENANT_ID}</strong>
            </span>
            <span className="context-chip">
              <span>Officer</span>
              <strong className="mono">{OFFICER_ID}</strong>
            </span>
            <span
              className={`service-chip ${serviceOnline ? "service-chip--online" : "service-chip--stopped"}`}
              aria-live="polite"
            >
              <span className="service-dot" aria-hidden="true" />
              {serviceOnline ? "Online" : "Stopped — Fail Closed"}
            </span>
            {fixtureMode && <span className="fixture-chip">FIXTURE MODE</span>}
          </div>
        </div>
        <nav className="primary-nav" aria-label="Primary navigation">
          <Link
            to="/"
            search={fixtureSearch}
            className={page === "consents" ? "nav-link nav-link--active" : "nav-link"}
            aria-current={page === "consents" ? "page" : undefined}
          >
            Consents
          </Link>
          <Link
            to="/status"
            search={fixtureSearch}
            className={page === "status" ? "nav-link nav-link--active" : "nav-link"}
            aria-current={page === "status" ? "page" : undefined}
          >
            Status &amp; Check
          </Link>
          <Link
            to="/ops"
            search={fixtureSearch}
            className={page === "ops" ? "nav-link nav-link--active" : "nav-link"}
            aria-current={page === "ops" ? "page" : undefined}
          >
            Ops &amp; Proof
          </Link>
        </nav>
      </header>

      <main id="main-content" className="console-main" tabIndex={-1}>
        {service.status !== "online" && (
          <section className="outage-banner" role="alert" aria-live="assertive">
            <div className="outage-symbol" aria-hidden="true">!</div>
            <div>
              <strong>
                {service.status === "stopped"
                  ? "Consent Service Stopped (Fail-Closed)"
                  : "Consent Service Unavailable (Fail-Closed)"}
              </strong>
              <p>
                {service.status === "stopped"
                  ? "Consent-dependent checks are blocked (`allowed: false`). Statutory legal obligations remain verifiable."
                  : `Cannot reach ${API_BASE_URL}. Mock data is never loaded automatically; pass ?fixture=1 only for offline preview.`}
              </p>
            </div>
            <button
              type="button"
              className="btn btn--secondary btn--sm"
              onClick={() => void service.refreshHealth()}
            >
              Retry health
            </button>
          </section>
        )}
        {fixtureMode && (
          <section className="fixture-banner" role="status" aria-label="Fixture data notice">
            <strong>FIXTURE MODE</strong>
            <span>
              Synthetic customer-100234 preview loaded via <code>?fixture=1</code>. Live API
              mutations are disabled.
            </span>
          </section>
        )}
        <div className="page-heading">
          <div>
            <div className="eyebrow">BANKING CONSENT OPERATIONS</div>
            <h1>{title}</h1>
            <p>{description}</p>
          </div>
          <div className="heading-meta">
            <span className="meta-label">API TARGET</span>
            <span className="mono">{API_BASE_URL}</span>
          </div>
        </div>
        {children}
      </main>
      <footer className="console-footer">
        <span>
          TrustGate <span className="footer-separator">/</span> DPDP Act 2023 &amp; Rules 2025
        </span>
        <span className="mono">
          LLM: {service.llmEnabled === null ? "UNKNOWN" : service.llmEnabled ? "ENABLED" : "deterministic_off"}
        </span>
      </footer>
    </div>
  );
}
