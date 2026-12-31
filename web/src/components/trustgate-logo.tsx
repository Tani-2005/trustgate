/**
 * Bespoke TrustGate brand emblem: institutional vault-shield forming a gate
 * arch with a crisp teal verification mark representing fail-closed DPDP consent.
 */
export function TrustGateMark({ size = 34 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="tg-logo-mark"
    >
      <rect width="40" height="40" rx="10" fill="url(#tg-bg)" />
      <rect
        x="0.75"
        y="0.75"
        width="38.5"
        height="38.5"
        rx="9.25"
        stroke="url(#tg-border)"
        strokeWidth="1.5"
      />
      {/* Institutional Shield */}
      <path
        d="M20 7.5L30.5 11.5V19.6C30.5 25.8 25.95 30.65 20 32.8C14.05 30.65 9.5 25.8 9.5 19.6V11.5L20 7.5Z"
        fill="#0F2942"
        stroke="#38BDF8"
        strokeOpacity="0.28"
        strokeWidth="1.2"
      />
      {/* Vault Gate Arch */}
      <path
        d="M15.2 26.2V19.1C15.2 16.45 17.35 14.3 20 14.3C22.65 14.3 24.8 16.45 24.8 19.1V26.2"
        stroke="#E2E8F0"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeOpacity="0.9"
      />
      {/* Verified Consent Checkmark */}
      <path
        d="M16.6 21.1L19.1 23.6L24.1 18.2"
        stroke="#2DD4BF"
        strokeWidth="2.35"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <defs>
        <linearGradient
          id="tg-bg"
          x1="0"
          y1="0"
          x2="40"
          y2="40"
          gradientUnits="userSpaceOnUse"
        >
          <stop stopColor="#0B1F3A" />
          <stop offset="1" stopColor="#0E304B" />
        </linearGradient>
        <linearGradient
          id="tg-border"
          x1="0"
          y1="0"
          x2="40"
          y2="40"
          gradientUnits="userSpaceOnUse"
        >
          <stop stopColor="#2DD4BF" stopOpacity="0.55" />
          <stop offset="1" stopColor="#334155" stopOpacity="0.5" />
        </linearGradient>
      </defs>
    </svg>
  );
}

export function TrustGateLogo() {
  return (
    <div className="brand-lockup" aria-label="TrustGate DPDP Consent Operations">
      <TrustGateMark size={36} />
      <div className="brand-text">
        <div className="brand-wordmark">
          <span className="brand-name-trust">Trust</span>
          <span className="brand-name-gate">Gate</span>
          <span className="brand-badge">DPDP</span>
        </div>
        <span className="brand-caption">Consent Governance Console</span>
      </div>
    </div>
  );
}
