export type EtagComparisonStrength = "strong" | "weak";

export interface ParsedEntityTag {
  valid: boolean;
  weak: boolean;
  opaqueTag: string;
}

export interface EvaluateRfc9110PreconditionsInput {
  method: string;
  ifMatchHeader?: string | null;
  ifNoneMatchHeader?: string | null;
  currentEtag: string | null | undefined;
  requireIfMatchOnWrite?: boolean;
}

export interface EvaluateRfc9110PreconditionsResult {
  proceed: boolean;
  statusCode: 200 | 304 | 412 | 428;
  reason:
    | "PRECONDITIONS_SATISFIED"
    | "NOT_MODIFIED"
    | "IF_MATCH_FAILED"
    | "PRECONDITION_FAILED"
    | "MISSING_IF_MATCH";
}

export interface SanitizeRedirectHeadersResult {
  headers: Record<string, string>;
  strippedHeaders: string[];
  sameOrigin: boolean;
  schemeDowngrade: boolean;
}

const READ_METHODS = new Set(["GET", "HEAD"]);
const WRITE_METHODS = new Set(["PUT", "PATCH", "DELETE", "POST"]);
const SENSITIVE_REDIRECT_HEADERS = new Set([
  "authorization",
  "cookie",
  "proxy-authorization",
  "x-api-key",
]);

/**
 * Parses an RFC 9110 entity-tag token respecting strict uppercase `W/` prefix.
 */
export function parseStructuredEtag(raw: string | null | undefined): ParsedEntityTag {
  if (typeof raw !== "string") {
    return { valid: false, weak: false, opaqueTag: "" };
  }
  const trimmed = raw.trim();
  const weakMatch = /^W\/"([^"]*)"$/.exec(trimmed);
  if (weakMatch) {
    return { valid: true, weak: true, opaqueTag: weakMatch[1]! };
  }
  const strongMatch = /^"([^"]*)"$/.exec(trimmed);
  if (strongMatch) {
    return { valid: true, weak: false, opaqueTag: strongMatch[1]! };
  }
  return { valid: false, weak: false, opaqueTag: "" };
}

/**
 * Splits a comma-delimited `If-Match` or `If-None-Match` header respecting
 * quoted entity-tags containing commas and backslash-escaped quotes.
 */
export function parseHeaderEntityTagList(headerValue: string | null | undefined): string[] {
  if (!headerValue) return [];
  const tags: string[] = [];
  let current = "";
  let inQuotes = false;
  let escaped = false;

  for (let i = 0; i < headerValue.length; i += 1) {
    const ch = headerValue[i]!;
    if (inQuotes) {
      current += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
      current += ch;
    } else if (ch === ",") {
      const trimmed = current.trim();
      if (trimmed) tags.push(trimmed);
      current = "";
    } else {
      current += ch;
    }
  }

  const tail = current.trim();
  if (tail) tags.push(tail);
  return tags;
}

/**
 * Compares two entity-tags per RFC 9110 strong/weak equivalence rules:
 *  - strong comparison requires both tags to be strong (no `W/`) and opaque-equal.
 *  - weak comparison ignores `W/` weakness indicators and checks opaque equality.
 */
export function compareEtags(
  tagA: string | null | undefined,
  tagB: string | null | undefined,
  strength: EtagComparisonStrength,
): boolean {
  const parsedA = parseStructuredEtag(tagA);
  const parsedB = parseStructuredEtag(tagB);
  if (!parsedA.valid || !parsedB.valid) {
    return false;
  }
  if (strength === "strong" && (parsedA.weak || parsedB.weak)) {
    return false;
  }
  return parsedA.opaqueTag === parsedB.opaqueTag;
}

/**
 * Evaluates HTTP `If-Match` and `If-None-Match` preconditions in canonical
 * RFC 9110 evaluation order, distinguishing read `304 Not Modified` from write
 * `412 Precondition Failed` / `428 Precondition Required`.
 */
export function evaluateConditionalHttpPreconditions(
  input: EvaluateRfc9110PreconditionsInput,
): EvaluateRfc9110PreconditionsResult {
  const method = input.method.trim().toUpperCase();
  const isRead = READ_METHODS.has(method);
  const isWrite = WRITE_METHODS.has(method);
  const currentEtag = input.currentEtag?.trim() ?? "";

  // Step 1: Evaluate `If-Match` first (strong comparison per RFC 9110 §13.1.1)
  const rawIfMatch = input.ifMatchHeader?.trim();
  if (input.requireIfMatchOnWrite && isWrite && !rawIfMatch) {
    return {
      proceed: false,
      statusCode: 428,
      reason: "MISSING_IF_MATCH",
    };
  }

  if (rawIfMatch) {
    const candidates = parseHeaderEntityTagList(rawIfMatch);
    const matchedStrong =
      Boolean(currentEtag) &&
      candidates.some(
        (candidate) => candidate === "*" || compareEtags(candidate, currentEtag, "strong"),
      );
    if (!matchedStrong) {
      return {
        proceed: false,
        statusCode: 412,
        reason: "IF_MATCH_FAILED",
      };
    }
  }

  // Step 2: Evaluate `If-None-Match` second (weak comparison per RFC 9110 §13.1.2)
  const rawIfNoneMatch = input.ifNoneMatchHeader?.trim();
  if (rawIfNoneMatch) {
    const candidates = parseHeaderEntityTagList(rawIfNoneMatch);
    const matchedWeak =
      Boolean(currentEtag) &&
      candidates.some(
        (candidate) => candidate === "*" || compareEtags(candidate, currentEtag, "weak"),
      );
    if (matchedWeak) {
      return {
        proceed: false,
        statusCode: isRead ? 304 : 412,
        reason: isRead ? "NOT_MODIFIED" : "PRECONDITION_FAILED",
      };
    }
  }

  return {
    proceed: true,
    statusCode: 200,
    reason: "PRECONDITIONS_SATISFIED",
  };
}

/**
 * Strips sensitive authentication headers (`Authorization`, `Cookie`,
 * `Proxy-Authorization`, `X-Api-Key`) whenever an HTTP redirect changes scheme,
 * host, or port or downgrades HTTPS -> HTTP.
 */
export function sanitizeCrossOriginRedirectHeaders(input: {
  originalUrl: string;
  targetUrl: string;
  headers: Readonly<Record<string, string>>;
}): SanitizeRedirectHeadersResult {
  let sameOrigin = false;
  let schemeDowngrade = false;

  try {
    const orig = new URL(input.originalUrl);
    const target = new URL(input.targetUrl, orig);
    sameOrigin = orig.origin === target.origin;
    schemeDowngrade = orig.protocol === "https:" && target.protocol === "http:";
  } catch {
    sameOrigin = false;
  }

  const sanitized: Record<string, string> = {};
  const strippedHeaders: string[] = [];

  for (const [k, v] of Object.entries(input.headers)) {
    if (!sameOrigin && SENSITIVE_REDIRECT_HEADERS.has(k.toLowerCase())) {
      strippedHeaders.push(k);
      continue;
    }
    sanitized[k] = v;
  }

  return {
    headers: sanitized,
    strippedHeaders,
    sameOrigin,
    schemeDowngrade,
  };
}
