export interface IfMatchEvaluationResult {
  satisfied: boolean;
  statusCode: 200 | 412 | 428;
  reason:
    "MATCHED" | "WILDCARD_MATCH" | "MISSING_IF_MATCH" | "WEAK_ETAG_REJECTED" | "ETAG_MISMATCH";
}

const DEFAULT_AUTH_VARY_HEADERS = ["Accept-Encoding", "Authorization", "Cookie"] as const;

function stripQuotes(tag: string): string {
  const trimmed = tag.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

/**
 * Evaluates an HTTP `If-Match` precondition header using RFC 9110 strong ETag
 * comparison so mutating endpoints fail with 412/428 on stale versions.
 */
export function evaluateIfMatchPrecondition(input: {
  ifMatchHeader: string | null | undefined;
  currentStrongEtag: string;
  requireHeader?: boolean;
}): IfMatchEvaluationResult {
  const raw = input.ifMatchHeader?.trim() ?? "";
  if (!raw) {
    if (input.requireHeader) {
      return { satisfied: false, statusCode: 428, reason: "MISSING_IF_MATCH" };
    }
    return { satisfied: true, statusCode: 200, reason: "MATCHED" };
  }

  if (raw === "*") {
    return { satisfied: true, statusCode: 200, reason: "WILDCARD_MATCH" };
  }

  const currentNorm = stripQuotes(input.currentStrongEtag.replace(/^W\//i, ""));
  const candidates = raw
    .split(",")
    .map((t) => t.trim())
    .filter(Boolean);
  let sawWeak = false;

  for (const candidate of candidates) {
    if (/^W\//i.test(candidate)) {
      sawWeak = true;
      continue;
    }
    if (stripQuotes(candidate) === currentNorm) {
      return { satisfied: true, statusCode: 200, reason: "MATCHED" };
    }
  }

  if (sawWeak) {
    return { satisfied: false, statusCode: 412, reason: "WEAK_ETAG_REJECTED" };
  }
  return { satisfied: false, statusCode: 412, reason: "ETAG_MISMATCH" };
}

/**
 * Normalizes and deduplicates HTTP `Vary` header tokens case-insensitively,
 * preserving tenant-isolation headers (`Authorization`, `Cookie`) on
 * authenticated endpoints.
 */
export function normalizeVaryHeader(
  existingVary: string | null | undefined,
  options: {
    extraHeaders?: readonly string[];
    includeAuthIsolation?: boolean;
  } = {},
): string {
  const tokens: string[] = [];
  const seenLower = new Set<string>();

  const addToken = (raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) return;
    const lower = trimmed.toLowerCase();
    if (!seenLower.has(lower)) {
      seenLower.add(lower);
      tokens.push(trimmed);
    }
  };

  if (existingVary) {
    for (const part of existingVary.split(",")) {
      addToken(part);
    }
  }
  for (const h of options.extraHeaders ?? []) {
    addToken(h);
  }
  if (options.includeAuthIsolation !== false) {
    for (const authHeader of DEFAULT_AUTH_VARY_HEADERS) {
      addToken(authHeader);
    }
  }

  return tokens.join(", ");
}

import {
  evaluateConditionalHttpPreconditions,
  sanitizeCrossOriginRedirectHeaders,
  type EvaluateRfc9110PreconditionsInput,
  type EvaluateRfc9110PreconditionsResult,
  type SanitizeRedirectHeadersResult,
} from "./rfc9110-cache-redirect-guard";

export function evaluateRfc9110Preconditions(
  input: EvaluateRfc9110PreconditionsInput,
): EvaluateRfc9110PreconditionsResult {
  return evaluateConditionalHttpPreconditions(input);
}

export function sanitizeOutboundRedirectHeaders(input: {
  originalUrl: string;
  targetUrl: string;
  headers: Readonly<Record<string, string>>;
}): SanitizeRedirectHeadersResult {
  return sanitizeCrossOriginRedirectHeaders(input);
}
