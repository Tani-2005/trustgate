import { createHmac, timingSafeEqual } from "node:crypto";
import { TrustGateError } from "./store.ts";

export type TrustGateRole =
  | "officer"
  | "checker"
  | "dpo"
  | "cbs_service"
  | "admin"
  | "viewer";

export interface VerifiedJwtClaims {
  readonly sub?: string;
  readonly actor?: string;
  readonly tenant_id?: string;
  readonly role?: TrustGateRole;
  readonly exp?: number;
  readonly iat?: number;
}

const VALID_ROLES = new Set<TrustGateRole>([
  "officer",
  "checker",
  "dpo",
  "cbs_service",
  "admin",
  "viewer",
]);

/**
 * Signs a compact HS256 JWT (for UAT/tests and internal service-to-service tokens).
 */
export function signHs256Jwt(
  payload: Record<string, unknown>,
  secret: string,
): string {
  const header = Buffer.from(
    JSON.stringify({ alg: "HS256", typ: "JWT" }),
    "utf8",
  ).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signingInput = `${header}.${body}`;
  const sig = createHmac("sha256", secret).update(signingInput, "utf8").digest("base64url");
  return `${signingInput}.${sig}`;
}

/**
 * Verifies an HS256 JWT signature (when `secret` is provided) and validates `exp`.
 * Uses constant-time `timingSafeEqual` for signature comparison.
 */
export function verifyHs256Jwt(
  token: string,
  secret: string,
  nowMs = Date.now(),
): VerifiedJwtClaims {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new TrustGateError(401, "invalid_bearer_token", "Malformed bearer token.");
  }
  const [headerSeg, payloadSeg, sigSeg] = parts;
  let headerObj: Record<string, unknown>;
  try {
    headerObj = JSON.parse(Buffer.from(headerSeg, "base64url").toString("utf8")) as Record<string, unknown>;
  } catch {
    throw new TrustGateError(401, "invalid_bearer_token", "Malformed bearer token header.");
  }
  if (headerObj["alg"] !== "HS256") {
    throw new TrustGateError(401, "invalid_jwt_alg", "Only HS256 bearer tokens are accepted.");
  }

  const expectedSig = createHmac("sha256", secret)
    .update(`${headerSeg}.${payloadSeg}`, "utf8")
    .digest();
  let actualSig: Buffer;
  try {
    actualSig = Buffer.from(sigSeg, "base64url");
  } catch {
    throw new TrustGateError(401, "invalid_jwt_signature", "Malformed JWT signature encoding.");
  }
  if (
    expectedSig.length !== actualSig.length ||
    !timingSafeEqual(expectedSig, actualSig)
  ) {
    throw new TrustGateError(401, "invalid_jwt_signature", "Bearer token signature verification failed.");
  }

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(Buffer.from(payloadSeg, "base64url").toString("utf8")) as Record<string, unknown>;
  } catch {
    throw new TrustGateError(401, "invalid_bearer_token", "Malformed bearer token payload.");
  }

  if (typeof payload["exp"] === "number" && payload["exp"] * 1000 <= nowMs) {
    throw new TrustGateError(401, "jwt_expired", "Bearer token has expired.");
  }

  const roleRaw = payload["role"];
  let role: TrustGateRole | undefined;
  if (typeof roleRaw === "string") {
    if (!VALID_ROLES.has(roleRaw as TrustGateRole)) {
      throw new TrustGateError(403, "invalid_role", `Unknown role "${roleRaw}".`);
    }
    role = roleRaw as TrustGateRole;
  }

  return {
    ...(typeof payload["sub"] === "string" ? { sub: payload["sub"] } : {}),
    ...(typeof payload["actor"] === "string" ? { actor: payload["actor"] } : {}),
    ...(typeof payload["tenant_id"] === "string" ? { tenant_id: payload["tenant_id"] } : {}),
    ...(role !== undefined ? { role } : {}),
    ...(typeof payload["exp"] === "number" ? { exp: payload["exp"] } : {}),
    ...(typeof payload["iat"] === "number" ? { iat: payload["iat"] } : {}),
  };
}

/**
 * Enforces RBAC when an explicit role claim is present on the auth context.
 * Rejects insufficient roles (e.g., `viewer` attempting a mutation or `officer`
 * attempting a checker-only approval when role claims are active).
 */
export function assertRoleAllowed(
  role: TrustGateRole | undefined,
  allowedRoles: readonly TrustGateRole[],
  action: string,
): void {
  if (role === undefined) {
    return;
  }
  if (!allowedRoles.includes(role)) {
    throw new TrustGateError(
      403,
      "insufficient_role",
      `Role "${role}" is not permitted to perform "${action}".`,
    );
  }
}

/**
 * Enforces maker-checker segregation: the officer who recorded a pending print
 * or guardian consent cannot approve the same record.
 */
export function assertMakerCheckerSegregation(
  makerActor: string | null | undefined,
  checkerActor: string,
): void {
  if (!makerActor) {
    return;
  }
  if (makerActor.trim().toLowerCase() === checkerActor.trim().toLowerCase()) {
    throw new TrustGateError(
      403,
      "maker_checker_violation",
      `Maker "${makerActor}" cannot approve their own pending consent record (segregation of duties).`,
    );
  }
}
