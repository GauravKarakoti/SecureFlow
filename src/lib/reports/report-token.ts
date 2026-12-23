import crypto from "node:crypto";
import {
  enforceTokenResourceBindings,
  mapTokenFailureReason,
  type StrictTokenVerificationResult,
} from "./token-scope-size-guard";

/**
 * HMAC-SHA256 Signed Shareable Security Report Token Generator & Verifier (#2325)
 */

export type ReportTokenScope = "READ_REPORT" | "EXPORT_JSON" | "AUDITOR_DOSSIER";

export interface ReportTokenPayload {
  reportId: string;
  scope: ReportTokenScope;
  issuedAt: number; // epoch ms
  expiresAt: number; // epoch ms
  repositoryId?: string;
}

export interface VerifyReportTokenResult {
  valid: boolean;
  payload?: ReportTokenPayload;
  reason?: "malformed_token" | "invalid_signature" | "expired_token" | "scope_mismatch";
}

function signSegment(encodedPayload: string, secret: string): string {
  return crypto.createHmac("sha256", secret).update(encodedPayload).digest("base64url");
}

/**
 * Generate a URL-safe HMAC-SHA256 signed token for a shareable security report.
 */
export function signReportToken(
  input: {
    reportId: string;
    scope?: ReportTokenScope;
    ttlSeconds?: number;
    repositoryId?: string;
    nowMs?: number;
  },
  secret: string,
): string {
  if (!secret || secret.length < 16) {
    throw new Error("Report token signing secret must be at least 16 characters.");
  }

  const nowMs = input.nowMs ?? Date.now();
  const ttlSeconds = Math.max(60, input.ttlSeconds ?? 3600);
  const payload: ReportTokenPayload = {
    reportId: input.reportId,
    scope: input.scope ?? "READ_REPORT",
    issuedAt: nowMs,
    expiresAt: nowMs + ttlSeconds * 1000,
    ...(input.repositoryId ? { repositoryId: input.repositoryId } : {}),
  };

  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = signSegment(encoded, secret);
  return `${encoded}.${sig}`;
}

/**
 * Verify an HMAC-SHA256 signed shareable report token using constant-time comparison.
 */
export function verifyReportToken(
  token: string,
  secret: string,
  options: { requiredScope?: ReportTokenScope; nowMs?: number } = {},
): VerifyReportTokenResult {
  if (!token || typeof token !== "string") {
    return { valid: false, reason: "malformed_token" };
  }

  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { valid: false, reason: "malformed_token" };
  }

  const [encoded, providedSig] = parts;
  const expectedSig = signSegment(encoded, secret);

  const bufProvided = Buffer.from(providedSig, "utf8");
  const bufExpected = Buffer.from(expectedSig, "utf8");
  if (
    bufProvided.length !== bufExpected.length ||
    !crypto.timingSafeEqual(bufProvided, bufExpected)
  ) {
    return { valid: false, reason: "invalid_signature" };
  }

  let payload: ReportTokenPayload;
  try {
    payload = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) as ReportTokenPayload;
  } catch {
    return { valid: false, reason: "malformed_token" };
  }

  if (!payload || typeof payload.reportId !== "string" || typeof payload.expiresAt !== "number") {
    return { valid: false, reason: "malformed_token" };
  }

  const nowMs = options.nowMs ?? Date.now();
  if (nowMs > payload.expiresAt) {
    return { valid: false, reason: "expired_token" };
  }

  if (options.requiredScope && payload.scope !== options.requiredScope) {
    return { valid: false, reason: "scope_mismatch" };
  }

  return { valid: true, payload };
}

export function verifyReportTokenStrict(
  token: string,
  secret: string,
  options: {
    requiredScope?: ReportTokenScope;
    requiredReportId?: string;
    requiredRepositoryId?: string;
    nowMs?: number;
  } = {},
): StrictTokenVerificationResult {
  const base = verifyReportToken(token, secret, {
    requiredScope: options.requiredScope,
    nowMs: options.nowMs,
  });
  if (!base.valid || !base.payload) {
    return { valid: false, reason: mapTokenFailureReason(base.reason) };
  }
  return enforceTokenResourceBindings(base.payload, {
    requiredScope: options.requiredScope,
    requiredReportId: options.requiredReportId,
    requiredRepositoryId: options.requiredRepositoryId,
  });
}
