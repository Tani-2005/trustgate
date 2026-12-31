import type { ConsentStatus, ErasureStatus, ProcessorAckStage } from "@/lib/api";

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

export function formatDateOnly(iso: string | null | undefined): string {
  if (!iso) return "—";
  return iso.slice(0, 10);
}

export function channelLabel(channel: string): string {
  switch (channel) {
    case "otp":
      return "OTP";
    case "whatsapp":
      return "WhatsApp";
    case "print_handover":
      return "Print handover";
    case "print_guardian_otp":
      return "Print + Guardian OTP";
    case "consent_manager":
      return "Consent Manager";
    default:
      return channel;
  }
}

export function ConsentStatusPill({
  status,
  notificationFlagged,
}: {
  status: ConsentStatus;
  notificationFlagged?: boolean;
}) {
  if (status === "active" && notificationFlagged) {
    return <span className="status-pill status-pill--flagged">Active (flagged)</span>;
  }
  switch (status) {
    case "active":
      return <span className="status-pill status-pill--active">Active</span>;
    case "pending":
      return <span className="status-pill status-pill--pending">Pending</span>;
    case "expired":
      return <span className="status-pill status-pill--expired">Expired</span>;
    case "withdrawn":
      return <span className="status-pill status-pill--withdrawn">Withdrawn</span>;
    case "failed":
      return <span className="status-pill status-pill--failed">Failed</span>;
  }
}

export function ErasureStatusPill({ status }: { status: ErasureStatus }) {
  if (status === "done") return <span className="status-pill status-pill--active">Erased</span>;
  if (status === "held") return <span className="status-pill status-pill--flagged">Held (legal)</span>;
  return <span className="status-pill status-pill--pending">Pending</span>;
}

export function AckStagePill({ stage }: { stage: ProcessorAckStage }) {
  if (stage === "erased") return <span className="status-pill status-pill--active">erased</span>;
  if (stage === "held_with_reason") {
    return <span className="status-pill status-pill--flagged">held_with_reason</span>;
  }
  return <span className="status-pill status-pill--pending">ack_received</span>;
}
