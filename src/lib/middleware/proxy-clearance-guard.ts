export type TrustedProxyRejectionReason =
  | "HEADER_INJECTION"
  | "MISSING_HOST"
  | "INVALID_HOST"
  | "UNTRUSTED_HOST"
  | "INVALID_PROTOCOL"
  | "AMBIGUOUS_FORWARDED_HOST";

export interface ResolveTrustedProxyOriginInput {
  headers: Headers | Record<string, string | string[] | undefined>;
  allowedHosts: readonly string[];
  trustProxyHops?: number;
  defaultProtocol?: "http" | "https";
  rejectMultiValueForwardedHost?: boolean;
}

export interface TrustedProxyOriginResult {
  trusted: boolean;
  protocol?: "http" | "https";
  host?: string;
  origin?: string;
  rejectionReason?: TrustedProxyRejectionReason;
  reason?: string;
}

export type StepUpClearanceDecisionCode =
  | "ALLOWED"
  | "UNAUTHENTICATED"
  | "STALE_SESSION_CLAIMS"
  | "INSUFFICIENT_CLEARANCE"
  | "STEP_UP_REQUIRED";

export interface StepUpClearancePolicyInput {
  sessionClearance: number | null | undefined;
  requiredClearance: number;
  sessionIssuedAtMs?: number | null;
  lastMfaAtMs?: number | null;
  roleUpdatedAtMs?: number | null;
  maxStepUpAgeMs?: number;
  requireStepUpFromLevel?: number;
  nowMs?: number;
}

export interface StepUpClearancePolicyResult {
  allowed: boolean;
  code: StepUpClearanceDecisionCode;
  effectiveClearance: number | null;
  requiredClearance: number;
  stepUpAgeMs?: number;
  reason?: string;
}

const DEFAULT_MAX_STEP_UP_AGE_MS = 15 * 60 * 1000;
const SECURITY_LEAD_LEVEL = 2;
const HOSTNAME_PORT_RE =
  /^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*)(?::(\d{1,5}))?$/;

function readHeaderValue(
  headers: Headers | Record<string, string | string[] | undefined>,
  name: string,
): string | undefined {
  const target = name.toLowerCase();
  if (typeof (headers as Headers).get === "function") {
    const val = (headers as Headers).get(target);
    return val === null ? undefined : val;
  }
  const record = headers as Record<string, string | string[] | undefined>;
  for (const [k, v] of Object.entries(record)) {
    if (k.toLowerCase() !== target) continue;
    if (Array.isArray(v)) return v.join(", ");
    return v;
  }
  return undefined;
}

function hasControlOrInjectionChars(raw: string): boolean {
  return /[\r\n\0]/.test(raw);
}

function parseStrictHostAndPort(
  candidate: string,
): { normalizedHost: string; hostnameOnly: string } | null {
  const trimmed = candidate.trim().toLowerCase();
  if (!trimmed || trimmed.includes("@") || trimmed.includes("/") || trimmed.includes("\\")) {
    return null;
  }
  const match = trimmed.match(HOSTNAME_PORT_RE);
  if (!match) return null;
  if (match[1] !== undefined) {
    const port = Number(match[1]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return null;
    }
  }
  const colonIdx = trimmed.startsWith("[") ? trimmed.indexOf("]:") : trimmed.lastIndexOf(":");
  const hostnameOnly =
    colonIdx !== -1
      ? trimmed.startsWith("[")
        ? trimmed.slice(0, colonIdx + 1)
        : trimmed.slice(0, colonIdx)
      : trimmed;
  return { normalizedHost: trimmed, hostnameOnly };
}

/**
 * Resolves and strictly validates the canonical proxy origin across multi-hop
 * `X-Forwarded-Host` / `X-Forwarded-Proto` boundaries, preventing host-header
 * smuggling, scheme downgrade/XSS protocols, and CRLF header injection.
 */
export function resolveTrustedProxyOrigin(
  input: ResolveTrustedProxyOriginInput,
): TrustedProxyOriginResult {
  const trustProxyHops = Math.max(0, Math.floor(input.trustProxyHops ?? 1));
  const defaultProtocol = input.defaultProtocol ?? "https";
  const allowedSet = new Set(
    input.allowedHosts.map((h) => h.trim().toLowerCase()).filter((h) => h.length > 0),
  );

  const rawForwardedHost = readHeaderValue(input.headers, "x-forwarded-host");
  const rawForwardedProto = readHeaderValue(input.headers, "x-forwarded-proto");
  const rawDirectHost = readHeaderValue(input.headers, "host");

  for (const raw of [rawForwardedHost, rawForwardedProto, rawDirectHost]) {
    if (raw !== undefined && hasControlOrInjectionChars(raw)) {
      return {
        trusted: false,
        rejectionReason: "HEADER_INJECTION",
        reason: "Header contains illegal CR/LF or NUL control characters",
      };
    }
  }

  let selectedRawHost: string | undefined;
  if (trustProxyHops > 0 && rawForwardedHost !== undefined && rawForwardedHost.trim() !== "") {
    const hostHops = rawForwardedHost
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    if (input.rejectMultiValueForwardedHost && hostHops.length > trustProxyHops) {
      return {
        trusted: false,
        rejectionReason: "AMBIGUOUS_FORWARDED_HOST",
        reason: `X-Forwarded-Host contains ${hostHops.length} hops exceeding trustProxyHops (${trustProxyHops})`,
      };
    }
    const boundaryIdx = Math.max(0, hostHops.length - trustProxyHops);
    selectedRawHost = hostHops[boundaryIdx];
  } else {
    selectedRawHost = rawDirectHost?.trim();
  }

  if (!selectedRawHost) {
    return {
      trusted: false,
      rejectionReason: "MISSING_HOST",
      reason: "Request lacks a verifiable Host or X-Forwarded-Host header",
    };
  }

  const parsedHost = parseStrictHostAndPort(selectedRawHost);
  if (!parsedHost) {
    return {
      trusted: false,
      rejectionReason: "INVALID_HOST",
      reason: `Host header '${selectedRawHost}' failed strict host[:port] grammar check`,
    };
  }

  if (!allowedSet.has(parsedHost.normalizedHost) && !allowedSet.has(parsedHost.hostnameOnly)) {
    return {
      trusted: false,
      rejectionReason: "UNTRUSTED_HOST",
      reason: `Host '${parsedHost.normalizedHost}' is not in the configured allowedHosts allowlist`,
    };
  }

  let protocol: "http" | "https" = defaultProtocol;
  if (trustProxyHops > 0 && rawForwardedProto !== undefined && rawForwardedProto.trim() !== "") {
    const protoHops = rawForwardedProto
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.length > 0);
    const boundaryProto = protoHops[Math.max(0, protoHops.length - trustProxyHops)] ?? "";
    if (boundaryProto !== "http" && boundaryProto !== "https") {
      return {
        trusted: false,
        rejectionReason: "INVALID_PROTOCOL",
        reason: `Unsupported X-Forwarded-Proto scheme '${boundaryProto}'`,
      };
    }
    protocol = boundaryProto;
  }

  return {
    trusted: true,
    protocol,
    host: parsedHost.normalizedHost,
    origin: `${protocol}://${parsedHost.normalizedHost}`,
  };
}

/**
 * Evaluates stale-session claim revocation (`roleUpdatedAtMs`) and MFA step-up
 * freshness (`maxStepUpAgeMs`) on elevated operator/security-lead actions.
 */
export function evaluateStepUpClearancePolicy(
  input: StepUpClearancePolicyInput,
): StepUpClearancePolicyResult {
  const nowMs =
    typeof input.nowMs === "number" && Number.isFinite(input.nowMs) ? input.nowMs : Date.now();
  const maxStepUpAgeMs = Math.max(
    1,
    Math.floor(input.maxStepUpAgeMs ?? DEFAULT_MAX_STEP_UP_AGE_MS),
  );
  const requireStepUpFromLevel = input.requireStepUpFromLevel ?? SECURITY_LEAD_LEVEL;

  if (input.sessionClearance === null || input.sessionClearance === undefined) {
    return {
      allowed: false,
      code: "UNAUTHENTICATED",
      effectiveClearance: null,
      requiredClearance: input.requiredClearance,
      reason: "Authenticated session required for clearance verification",
    };
  }

  if (typeof input.roleUpdatedAtMs === "number" && Number.isFinite(input.roleUpdatedAtMs)) {
    if (
      typeof input.sessionIssuedAtMs !== "number" ||
      !Number.isFinite(input.sessionIssuedAtMs) ||
      input.sessionIssuedAtMs < input.roleUpdatedAtMs
    ) {
      return {
        allowed: false,
        code: "STALE_SESSION_CLAIMS",
        effectiveClearance: input.sessionClearance,
        requiredClearance: input.requiredClearance,
        reason: "Session claims predate the latest role/permission change and must be refreshed",
      };
    }
  }

  if (input.sessionClearance < input.requiredClearance) {
    return {
      allowed: false,
      code: "INSUFFICIENT_CLEARANCE",
      effectiveClearance: input.sessionClearance,
      requiredClearance: input.requiredClearance,
      reason: `Clearance level ${input.sessionClearance} is below required level ${input.requiredClearance}`,
    };
  }

  if (input.requiredClearance >= requireStepUpFromLevel) {
    if (
      typeof input.lastMfaAtMs !== "number" ||
      !Number.isFinite(input.lastMfaAtMs) ||
      input.lastMfaAtMs > nowMs
    ) {
      return {
        allowed: false,
        code: "STEP_UP_REQUIRED",
        effectiveClearance: input.sessionClearance,
        requiredClearance: input.requiredClearance,
        reason: "Recent MFA step-up timestamp is missing or invalid for privileged clearance",
      };
    }

    const stepUpAgeMs = nowMs - input.lastMfaAtMs;
    if (stepUpAgeMs > maxStepUpAgeMs) {
      return {
        allowed: false,
        code: "STEP_UP_REQUIRED",
        effectiveClearance: input.sessionClearance,
        requiredClearance: input.requiredClearance,
        stepUpAgeMs,
        reason: `MFA step-up verification expired (${stepUpAgeMs}ms > ${maxStepUpAgeMs}ms)`,
      };
    }

    return {
      allowed: true,
      code: "ALLOWED",
      effectiveClearance: input.sessionClearance,
      requiredClearance: input.requiredClearance,
      stepUpAgeMs,
    };
  }

  return {
    allowed: true,
    code: "ALLOWED",
    effectiveClearance: input.sessionClearance,
    requiredClearance: input.requiredClearance,
  };
}
