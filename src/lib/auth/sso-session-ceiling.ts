export const DEFAULT_SAML_CLOCK_SKEW_MS = 5 * 60 * 1000;
export const MAX_ALLOWED_SAML_CLOCK_SKEW_MS = 10 * 60 * 1000;
export const DEFAULT_OIDC_CLOCK_SKEW_SECONDS = 60;
export const MAX_ALLOWED_OIDC_CLOCK_SKEW_SECONDS = 300;
export const DEFAULT_ABSOLUTE_SESSION_CEILING_SECONDS = 12 * 60 * 60; // 12 hours

export interface SamlWindowVerificationResult {
  valid: boolean;
  reasonCode?: "MALFORMED_TIMESTAMP" | "INVERTED_WINDOW" | "NOT_YET_VALID" | "EXPIRED";
  message?: string;
}

/**
 * Verifies SAML 2.0 `Conditions` NotBefore and NotOnOrAfter bounds with bounded
 * clock skew tolerance and inverted/malformed timestamp detection.
 */
export function verifySamlAssertionWindow(input: {
  notBeforeRaw?: string | null;
  notOnOrAfterRaw?: string | null;
  nowMs?: number;
  maxSkewMs?: number;
}): SamlWindowVerificationResult {
  const nowMs = input.nowMs ?? Date.now();
  const skewMs = Math.min(
    MAX_ALLOWED_SAML_CLOCK_SKEW_MS,
    Math.max(0, input.maxSkewMs ?? DEFAULT_SAML_CLOCK_SKEW_MS),
  );

  let nbMs: number | null = null;
  let noaMs: number | null = null;

  if (input.notBeforeRaw) {
    const parsed = Date.parse(input.notBeforeRaw);
    if (!Number.isFinite(parsed)) {
      return {
        valid: false,
        reasonCode: "MALFORMED_TIMESTAMP",
        message: "SAML assertion contains an invalid NotBefore timestamp.",
      };
    }
    nbMs = parsed;
  }

  if (input.notOnOrAfterRaw) {
    const parsed = Date.parse(input.notOnOrAfterRaw);
    if (!Number.isFinite(parsed)) {
      return {
        valid: false,
        reasonCode: "MALFORMED_TIMESTAMP",
        message: "SAML assertion contains an invalid NotOnOrAfter timestamp.",
      };
    }
    noaMs = parsed;
  }

  if (nbMs !== null && noaMs !== null && nbMs >= noaMs) {
    return {
      valid: false,
      reasonCode: "INVERTED_WINDOW",
      message: "SAML assertion validity window is inverted (NotBefore >= NotOnOrAfter).",
    };
  }

  if (nbMs !== null && nowMs + skewMs < nbMs) {
    return {
      valid: false,
      reasonCode: "NOT_YET_VALID",
      message: "SAML assertion is not yet valid (NotBefore).",
    };
  }

  if (noaMs !== null && nowMs - skewMs >= noaMs) {
    return {
      valid: false,
      reasonCode: "EXPIRED",
      message: "SAML assertion has expired (NotOnOrAfter).",
    };
  }

  return { valid: true };
}

export interface OidcTemporalVerificationResult {
  valid: boolean;
  reasonCode?: "MISSING_EXP" | "EXPIRED" | "NOT_YET_VALID" | "FUTURE_IAT" | "EXCESSIVE_TTL";
  message?: string;
}

/**
 * Verifies OIDC ID token temporal claims (`exp`, optional `nbf` and `iat`) under
 * bounded clock skew and optional maximum token lifetime.
 */
export function verifyOidcTokenTemporalClaims(input: {
  exp: unknown;
  nbf?: unknown;
  iat?: unknown;
  nowSeconds?: number;
  maxSkewSeconds?: number;
  maxTokenLifetimeSeconds?: number;
}): OidcTemporalVerificationResult {
  if (typeof input.exp !== "number" || !Number.isFinite(input.exp)) {
    return {
      valid: false,
      reasonCode: "MISSING_EXP",
      message: "OIDC ID token is missing a numeric exp claim.",
    };
  }

  const nowSec = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skewSec = Math.min(
    MAX_ALLOWED_OIDC_CLOCK_SKEW_SECONDS,
    Math.max(0, input.maxSkewSeconds ?? DEFAULT_OIDC_CLOCK_SKEW_SECONDS),
  );

  if (nowSec - skewSec >= input.exp) {
    return {
      valid: false,
      reasonCode: "EXPIRED",
      message: "OIDC ID token has expired.",
    };
  }

  if (typeof input.nbf === "number" && Number.isFinite(input.nbf)) {
    if (nowSec + skewSec < input.nbf) {
      return {
        valid: false,
        reasonCode: "NOT_YET_VALID",
        message: "OIDC ID token is not yet valid (nbf).",
      };
    }
  }

  if (typeof input.iat === "number" && Number.isFinite(input.iat)) {
    if (input.iat > nowSec + skewSec) {
      return {
        valid: false,
        reasonCode: "FUTURE_IAT",
        message: "OIDC ID token issued-at (iat) exceeds allowed clock skew.",
      };
    }
    if (
      typeof input.maxTokenLifetimeSeconds === "number" &&
      input.maxTokenLifetimeSeconds > 0 &&
      input.exp - input.iat > input.maxTokenLifetimeSeconds
    ) {
      return {
        valid: false,
        reasonCode: "EXCESSIVE_TTL",
        message: `OIDC ID token lifetime exceeds maximum ${input.maxTokenLifetimeSeconds}s.`,
      };
    }
  }

  return { valid: true };
}

export interface SlidingSessionWindowInput {
  sessionCreatedAtMs: number;
  lastActivityAtMs: number;
  nowMs?: number;
  idleTimeoutMs: number;
  warningDurationMs: number;
  absoluteSessionCeilingMs?: number;
}

export interface SlidingSessionWindowDecision {
  active: boolean;
  shouldWarn: boolean;
  status: "ACTIVE" | "IDLE_WARNING" | "IDLE_EXPIRED" | "ABSOLUTE_CEILING_EXCEEDED";
  remainingIdleMs: number;
  remainingCeilingMs: number | null;
  effectiveExpiresAtMs: number;
}

/**
 * Evaluates a session against both a sliding inactivity timeout window and an
 * immutable absolute session-lifetime ceiling.
 */
export function evaluateIdleSlidingSessionWindow(
  input: SlidingSessionWindowInput,
): SlidingSessionWindowDecision {
  const nowMs = input.nowMs ?? Date.now();
  const idleDeadlineMs = input.lastActivityAtMs + Math.max(0, input.idleTimeoutMs);
  const remainingIdleMs = Math.max(0, idleDeadlineMs - nowMs);

  const hasCeiling =
    typeof input.absoluteSessionCeilingMs === "number" &&
    Number.isFinite(input.absoluteSessionCeilingMs) &&
    input.absoluteSessionCeilingMs > 0;

  const ceilingDeadlineMs = hasCeiling
    ? input.sessionCreatedAtMs + (input.absoluteSessionCeilingMs as number)
    : null;
  const remainingCeilingMs =
    ceilingDeadlineMs !== null ? Math.max(0, ceilingDeadlineMs - nowMs) : null;

  const effectiveExpiresAtMs =
    ceilingDeadlineMs !== null ? Math.min(idleDeadlineMs, ceilingDeadlineMs) : idleDeadlineMs;

  if (remainingCeilingMs !== null && remainingCeilingMs <= 0) {
    return {
      active: false,
      shouldWarn: false,
      status: "ABSOLUTE_CEILING_EXCEEDED",
      remainingIdleMs: 0,
      remainingCeilingMs: 0,
      effectiveExpiresAtMs,
    };
  }

  if (remainingIdleMs <= 0) {
    return {
      active: false,
      shouldWarn: false,
      status: "IDLE_EXPIRED",
      remainingIdleMs: 0,
      remainingCeilingMs,
      effectiveExpiresAtMs,
    };
  }

  const remainingEffectiveMs = Math.max(0, effectiveExpiresAtMs - nowMs);
  const shouldWarn = remainingEffectiveMs <= Math.max(0, input.warningDurationMs);

  return {
    active: true,
    shouldWarn,
    status: shouldWarn ? "IDLE_WARNING" : "ACTIVE",
    remainingIdleMs,
    remainingCeilingMs,
    effectiveExpiresAtMs,
  };
}
