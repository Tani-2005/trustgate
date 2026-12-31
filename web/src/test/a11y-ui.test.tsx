import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { AckStagePill, ConsentStatusPill, ErasureStatusPill } from "@/components/status-pill";
import { fixturePrincipalConsents } from "@/lib/fixtures";

describe("Status pills & accessible compliance rendering", () => {
  it("renders Active (flagged) cleanly without dropping active state label", () => {
    const view = render(<ConsentStatusPill status="active" notificationFlagged={true} />);
    expect(view.getByText("Active (flagged)")).toBeInTheDocument();
  });

  it("renders all DPDP consent, erasure, and two-stage processor ack badges", () => {
    const view = render(
      <div>
        <ConsentStatusPill status="active" />
        <ConsentStatusPill status="pending" />
        <ConsentStatusPill status="expired" />
        <ConsentStatusPill status="withdrawn" />
        <ConsentStatusPill status="failed" />
        <ErasureStatusPill status="done" />
        <ErasureStatusPill status="held" />
        <AckStagePill stage="ack_received" />
        <AckStagePill stage="erased" />
        <AckStagePill stage="held_with_reason" />
      </div>,
    );

    for (const label of [
      "Active",
      "Pending",
      "Expired",
      "Withdrawn",
      "Failed",
      "Erased",
      "Held (legal)",
      "ack_received",
      "erased",
      "held_with_reason",
    ]) {
      expect(view.getByText(label)).toBeInTheDocument();
    }
  });

  it("keeps Customer 100234 fixture aligned with 5 consents and 3 statutory notice-only items", () => {
    expect(fixturePrincipalConsents.principal.cbs_customer_id).toBe("100234");
    expect(fixturePrincipalConsents.consents).toHaveLength(5);
    expect(fixturePrincipalConsents.notice_only_items).toHaveLength(3);
  });
});
