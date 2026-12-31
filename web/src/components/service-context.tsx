import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

import { api, ApiError, type HealthResponse } from "@/lib/api";

export type ServiceStatus = "online" | "stopped" | "unavailable";

interface ServiceContextValue {
  status: ServiceStatus;
  health: HealthResponse | null;
  llmEnabled: boolean | null;
  refreshHealth: () => Promise<void>;
  reportError: (error: unknown) => void;
}

const ServiceContext = createContext<ServiceContextValue | null>(null);

function statusFromHealth(health: HealthResponse): ServiceStatus {
  if (health.consent_service_enabled === false) {
    return "stopped";
  }
  const normalized = health.status?.toLowerCase();
  if (normalized === "degraded") {
    return "stopped";
  }
  return "online";
}

export function ServiceProvider({ children }: { children: React.ReactNode }) {
  const [status, setStatus] = useState<ServiceStatus>("unavailable");
  const [health, setHealth] = useState<HealthResponse | null>(null);

  const refreshHealth = useCallback(async () => {
    try {
      const currentHealth = await api.health();
      setHealth(currentHealth);
      setStatus(statusFromHealth(currentHealth));
    } catch {
      setHealth(null);
      setStatus("unavailable");
    }
  }, []);

  const reportError = useCallback((error: unknown) => {
    if (error instanceof ApiError && error.unavailable) {
      setStatus(error.code === "service_unavailable" ? "stopped" : "unavailable");
    }
  }, []);

  useEffect(() => {
    void refreshHealth();
    const timer = window.setInterval(() => void refreshHealth(), 20_000);
    return () => window.clearInterval(timer);
  }, [refreshHealth]);

  const llmEnabled = health ? health.llm_enabled : null;

  const value = useMemo(
    () => ({ status, health, llmEnabled, refreshHealth, reportError }),
    [health, llmEnabled, refreshHealth, reportError, status],
  );

  return <ServiceContext.Provider value={value}>{children}</ServiceContext.Provider>;
}

export function useConsentService() {
  const value = useContext(ServiceContext);
  if (!value) throw new Error("useConsentService must be used inside ServiceProvider");
  return value;
}

export function isUnavailableError(error: unknown) {
  return error instanceof ApiError && error.unavailable;
}
