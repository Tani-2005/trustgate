import { QueryClient } from "@tanstack/react-query";
import { createRouter, rootRouteId } from "@tanstack/react-router";
import { describe, expect, it } from "vitest";

import { createApiClient, TENANT_ID } from "@/lib/api";
import { routeTree } from "@/routeTree.gen";

describe("App routing", () => {
  it("matches all three TrustGate top-level routes (/, /status, /ops)", () => {
    const router = createRouter({ routeTree, context: { queryClient: new QueryClient() } });

    for (const path of ["/", "/status", "/ops"]) {
      const matches = router.matchRoutes(path);
      expect(matches.at(-1)?.routeId).not.toBe(rootRouteId);
    }
  });
});

describe("API client contract headers & fail-closed behavior", () => {
  it("attaches X-Tenant-Id on GET and Idempotency-Key on POST/PATCH", async () => {
    const calls: Array<{ url: string; method: string; headers: Headers }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      calls.push({ url: String(input), method: init?.method ?? "GET", headers });
      return new Response(JSON.stringify({ status: "ok", consent_service_enabled: true, llm_enabled: false, timestamp: "2026-12-31T00:00:00Z" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const client = createApiClient(mockFetch, "http://127.0.0.1:8787");
    await client.health();
    await client.withdrawConsent("C-5001", { actor: "OFF-104" });
    await client.updateErasureTask("er-1", { status: "done" });

    expect(calls[0]?.headers.get("X-Tenant-Id")).toBe(TENANT_ID);
    expect(calls[0]?.headers.get("Idempotency-Key")).toBeNull();
    expect(calls[1]?.method).toBe("POST");
    expect(calls[1]?.headers.get("X-Tenant-Id")).toBe(TENANT_ID);
    expect(calls[1]?.headers.get("Idempotency-Key")).toBeTruthy();
    expect(calls[2]?.method).toBe("PATCH");
    expect(calls[2]?.headers.get("Idempotency-Key")).toBeTruthy();
  });

  it("preserves fail-closed 503 JSON response on checkConsent", async () => {
    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          allowed: false,
          basis: "consent",
          consent_id: null,
          notice_version: null,
          reason: "service_unavailable",
          checked_at: "2026-12-31T00:00:00Z",
        }),
        { status: 503, headers: { "Content-Type": "application/json" } },
      );

    const client = createApiClient(mockFetch, "http://127.0.0.1:8787");
    const result = await client.checkConsent("100234", "MARKETING_WHATSAPP");
    expect(result.httpStatus).toBe(503);
    expect(result.data.allowed).toBe(false);
    expect(result.data.reason).toBe("service_unavailable");
  });
});
