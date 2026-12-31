import { createServer } from "node:http";
import { createTrustGateRuntime } from "./api.ts";
import { initializePostgresAdapter } from "./pg-store.ts";

function parsePort(raw: string | undefined): number {
  if (!raw || raw.trim().length === 0) {
    return 8787;
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
    throw new Error(`Invalid PORT value: "${raw}".`);
  }
  return parsed;
}

function parseEnv(raw: string | undefined): "uat" | "production" {
  return raw?.trim().toLowerCase() === "production" ? "production" : "uat";
}

function parseCorsOrigins(raw: string | undefined): readonly string[] | undefined {
  if (!raw || raw.trim().length === 0) {
    return undefined;
  }
  const origins = raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return origins.length > 0 ? origins : undefined;
}

const port = parsePort(process.env["PORT"]);
const env = parseEnv(process.env["TRUSTGATE_ENV"]);
const llmEnabled =
  process.env["LLM_ENABLED"] === undefined
    ? true
    : process.env["LLM_ENABLED"].toLowerCase() !== "false";
const cmWebhookSecret =
  process.env["CM_WEBHOOK_SECRET"]?.trim() || "trustgate-uat-cm-secret";
const jwtSecret = process.env["JWT_SECRET"]?.trim() || undefined;
const allowedOrigins = parseCorsOrigins(process.env["CORS_ORIGIN"]);
const demoOtpCode =
  env === "uat" && /^\d{6}$/.test(process.env["DEMO_OTP_CODE"]?.trim() ?? "")
    ? process.env["DEMO_OTP_CODE"]!.trim()
    : undefined;
const allowInsecureDb = process.env["ALLOW_INSECURE_DB"]?.toLowerCase() === "true";

// Fail-fast startup validation: in production DATABASE_URL is required with TLS,
// and whenever DATABASE_URL is set the connected role must be non-superuser / non-BYPASSRLS.
const pgInit = await initializePostgresAdapter({
  connectionString: process.env["DATABASE_URL"],
  env,
  allowInsecureDb,
});

const runtime = createTrustGateRuntime({
  env,
  llmEnabled,
  cmWebhookSecret,
  ...(jwtSecret !== undefined ? { jwtSecret } : {}),
  ...(pgInit ? { pgAdapter: pgInit.adapter } : {}),
  ...(allowedOrigins !== undefined ? { allowedOrigins } : {}),
  ...(demoOtpCode !== undefined ? { demoOtpCode } : {}),
});

const server = createServer((req, res) => {
  void runtime.handler(req, res);
});

server.listen(port, () => {
  const addr = server.address();
  const displayPort = typeof addr === "object" && addr ? addr.port : port;
  const roleInfo = pgInit ? `, pg_role=${pgInit.roleName}` : "";
  console.log(
    `TrustGate API listening on http://localhost:${displayPort} (env=${runtime.env}, storage=${runtime.storageMode}${roleInfo}, llm_enabled=${llmEnabled})`,
  );
});

function shutdown(signal: string): void {
  console.log(`Received ${signal}; shutting down TrustGate API server...`);
  server.close(() => {
    void pgInit?.pool.end?.().finally(() => {
      process.exit(0);
    });
    if (!pgInit?.pool.end) {
      process.exit(0);
    }
  });
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
