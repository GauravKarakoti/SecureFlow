import { createHash, timingSafeEqual } from "node:crypto";
import {
  evaluateLeastPrivilegeScopes,
  parseScopeToken,
  type LeastPrivilegeAuditResult,
  type ParsedScopeToken,
} from "./scope-evaluator";

/**
 * Constant-Time API Key Prefix Parser & Hierarchical RBAC Scope Evaluator (#2379)
 */

export {
  evaluateLeastPrivilegeScopes,
  parseScopeToken,
};
export type {
  LeastPrivilegeAuditResult,
  ParsedScopeToken,
};

export type ApiKeyEnvironment = "live" | "test";

export interface ParsedApiKey {
  environment: ApiKeyEnvironment;
  keyId: string;
  secretPart: string;
  secretDigest: string;
}

export interface ApiKeyVerificationResult {
  authorized: boolean;
  keyId?: string;
  environment?: ApiKeyEnvironment;
  reason?: "malformed_key" | "digest_mismatch" | "expired_key" | "insufficient_scope";
  leastPrivilegeAudit?: LeastPrivilegeAuditResult;
}

const API_KEY_REGEX = /^sf_(live|test)_([a-zA-Z0-9]{6,24})_([a-zA-Z0-9]{16,128})$/;

export function hashApiKeySecret(secretPart: string): string {
  return createHash("sha256").update(secretPart, "utf8").digest("hex");
}

/**
 * Parse a prefixed SecureFlow API key (`sf_live_<keyId>_<secret>` or `sf_test_<keyId>_<secret>`).
 */
export function parsePrefixedApiKey(rawKey: string): ParsedApiKey | null {
  if (!rawKey || typeof rawKey !== "string") return null;
  const match = rawKey.trim().match(API_KEY_REGEX);
  if (!match) return null;

  const environment = match[1] as ApiKeyEnvironment;
  const keyId = match[2]!;
  const secretPart = match[3]!;

  return {
    environment,
    keyId,
    secretPart,
    secretDigest: hashApiKeySecret(secretPart),
  };
}

/**
 * Evaluate whether `grantedScopes` satisfies `requiredScope` using hierarchical wildcards
 * (e.g. `admin:*` implies everything, `scans:*` implies `scans:read` & `scans:write`, `scans:write` implies `scans:read`).
 */
export function hasHierarchicalScope(
  grantedScopes: readonly string[],
  requiredScope: string,
): boolean {
  const req = requiredScope.trim().toLowerCase();
  if (!req) return true;
  return evaluateLeastPrivilegeScopes({
    grantedScopes,
    requiredScopes: [req],
    allowWildcards: true,
  }).allowed;
}

/**
 * Verify a presented API key against a stored digest, expiration, and required RBAC scope.
 */
export function verifyApiKeyWithScope(input: {
  rawKey: string;
  expectedDigestHex: string;
  grantedScopes: readonly string[];
  requiredScope: string;
  expiresAt?: Date | string | null;
  now?: Date;
  includeAudit?: boolean;
}): ApiKeyVerificationResult {
  const parsed = parsePrefixedApiKey(input.rawKey);
  if (!parsed) {
    return { authorized: false, reason: "malformed_key" };
  }

  const bufActual = Buffer.from(parsed.secretDigest, "utf8");
  const bufExpected = Buffer.from(input.expectedDigestHex.trim().toLowerCase(), "utf8");
  if (bufActual.length !== bufExpected.length || !timingSafeEqual(bufActual, bufExpected)) {
    return { authorized: false, reason: "digest_mismatch" };
  }

  if (input.expiresAt) {
    const expiry = new Date(input.expiresAt);
    const now = input.now ?? new Date();
    if (!Number.isNaN(expiry.getTime()) && now.getTime() > expiry.getTime()) {
      return { authorized: false, reason: "expired_key" };
    }
  }

  if (!hasHierarchicalScope(input.grantedScopes, input.requiredScope)) {
    return { authorized: false, reason: "insufficient_scope" };
  }

  const result: ApiKeyVerificationResult = {
    authorized: true,
    keyId: parsed.keyId,
    environment: parsed.environment,
  };

  if (input.includeAudit && input.requiredScope.trim()) {
    result.leastPrivilegeAudit = evaluateLeastPrivilegeScopes({
      grantedScopes: input.grantedScopes,
      requiredScopes: [input.requiredScope],
      allowWildcards: true,
    });
  }

  return result;
}
