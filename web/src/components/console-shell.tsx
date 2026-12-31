import type { ReactNode } from "react";
import { Link } from "@tanstack/react-router";

import { useConsentService } from "@/components/service-context";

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
  const fixtureSearch = fixtureMode ? { fixture: "1" } : {};

  return (
    <div className="console-frame">
      <a className="skip-link" href="#main-content">Skip to main content</a>
      <header className="console-header">
        <div className="console-topline">
          <div className="brand-lockup" aria-label="TrustGate consent management console">
            <span className="brand-name">TrustGate</span>
            <span className="brand-caption">Consent operations</span>
          </div>
          <div className="operator-context" aria-label="Current operator and tenant">
            <span className="context-chip"><span>Tenant</span><strong className="mono">bank-001</strong></span>
            <span className="context-chip"><span>Officer</span><strong className="mono">OFF-104</strong></span>
            <span
              className={`service-chip ${serviceOnline ? "service-chip--online" : "service-chip--stopped"}`}
              aria-live="polite"
              aria-label={serviceOnline ? "Consent service online" : "Consent service stopped, fail closed"}
            >
              <span className="service-dot" aria-hidden="true" />
              {serviceOnline ? "Online" : "Stopped — Fail Closed"}
            </span>
            {fixtureMode && <span className="fixture-chip">FIXTURE MODE</span>}
          </div>
        </div>
        <nav className="primary-nav" aria-label="Primary navigation">
          <Link to="/" search={fixtureSearch} className={page === "consents" ? "nav-link nav-link--active" : "nav-link"} aria-current={page === "consents" ? "page" : undefined}>
            Consents
          </Link>
          <Link to="/status" search={fixtureSearch} className={page === "status" ? "nav-link nav-link--active" : "nav-link"} aria-current={page === "status" ? "page" : undefined}>
            Status &amp; Check
          </Link>
          <Link to="/ops" search={fixtureSearch} className={page === "ops" ? "nav-link nav-link--active" : "nav-link"} aria-current={page === "ops" ? "page" : undefined}>
            Ops &amp; Proof
          </Link>
        </nav>
      </header>

      <main id="main-content" className="console-main" tabIndex={-1}>
        {service.status !== "online" && (
          <section className="outage-banner" role="alert" aria-live="assertive">
            <div className="outage-symbol" aria-hidden="true">!</div>
            <div>
              <strong>Consent Service Unavailable (Fail-Closed)</strong>
              <p>Consent records and decisions are not being substituted with sample data. Service actions remain subject to the live API.</p>
            </div>
          </section>
        )}
        {fixtureMode && (
          <section className="fixture-banner" aria-label="Fixture data notice">
            <strong>FIXTURE MODE</strong>
            <span>Synthetic customer-100234 data is displayed for preview only. API mutations are disabled.</span>
          </section>
        )}
        <div className="page-heading">
          <div>
            <div className="eyebrow">BANKING CONSENT OPERATIONS</div>
            <h1>{title}</h1>
            <p>{description}</p>
          </div>
          <div className="heading-meta">
            <span className="meta-label">TENANT</span>
            <span className="mono">bank-001</span>
          </div>
        </div>
        {children}
      </main>
      <footer className="console-footer">
        <span>TrustGate <span className="footer-separator">/</span> Consent operations</span>
        <span className="mono">Environment: {import.meta.env.MODE.toUpperCase()}</span>
      </footer>
    </div>
  );
}