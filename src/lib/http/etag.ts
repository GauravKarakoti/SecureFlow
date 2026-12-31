import { createHash } from "crypto";
import { NextResponse } from "next/server";
import {
  evaluateIfMatchPrecondition,
  normalizeVaryHeader,
  type IfMatchEvaluationResult,
} from "./conditional-preconditions";

export const PRIVATE_CACHE_CONTROL = "private, no-cache";

export interface ConditionalJsonOptions {
  status?: number;
  headers?: HeadersInit;
  /**
   * Optional payload override used exclusively for ETag hashing (for instance,
   * including tenant scope `userId` or omitting volatile export timestamps).
   */
  etagPayload?: unknown;
  /** Optional pre-serialized JSON string for 200 responses (e.g. pretty JSON downloads). */
  rawBody?: string;
}

function normalizeCanonicalValue(value: unknown, seen: WeakSet<object>): unknown {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return value;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (typeof value === "undefined" || typeof value === "function" || typeof value === "symbol") {
    return null;
  }
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }
  if (typeof value !== "object") {
    return String(value);
  }

  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);

  try {
    if (Array.isArray(value)) {
      return value.map((item) => normalizeCanonicalValue(item, seen));
    }
    if (value instanceof Set) {
      return Array.from(value.values()).map((item) => normalizeCanonicalValue(item, seen));
    }
    if (value instanceof Map) {
      const sortedEntries = Array.from(value.entries())
        .map(([k, v]) => [String(k), normalizeCanonicalValue(v, seen)] as const)
        .sort(([a], [b]) => a.localeCompare(b));
      return Object.fromEntries(sortedEntries);
    }

    const record: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const entry = (value as Record<string, unknown>)[key];
      if (entry === undefined || typeof entry === "function" || typeof entry === "symbol") {
        continue;
      }
      record[key] = normalizeCanonicalValue(entry, seen);
    }
    return record;
  } finally {
    seen.delete(value);
  }
}

/**
 * Produces deterministic canonical JSON suitable for content-based ETag hashing.
 */
export function canonicalJsonStringify(value: unknown): string {
  return JSON.stringify(normalizeCanonicalValue(value, new WeakSet()));
}

/**
 * Generates an RFC 9110 weak ETag (`W/"<hex>"`) for the supplied payload.
 */
export function generateWeakEtag(payload: unknown): string {
  const canonical = canonicalJsonStringify(payload);
  const digest = createHash("sha256").update(canonical, "utf8").digest("hex").slice(0, 32);
  return `W/"${digest}"`;
}

function extractOpaqueEtag(tag: string): string | null {
  const trimmed = tag.trim();
  const match = /^(?:W\/)?"([^"]*)"$/.exec(trimmed);
  return match ? match[1] : null;
}

/**
 * Parses an HTTP `If-None-Match` header into individual entity-tag tokens.
 */
export function parseIfNoneMatch(headerValue: string | null | undefined): string[] {
  if (!headerValue) return [];

  const tokens: string[] = [];
  let current = "";
  let inQuotes = false;

  for (let i = 0; i < headerValue.length; i++) {
    const ch = headerValue[i]!;
    if (ch === '"') {
      inQuotes = !inQuotes;
      current += ch;
    } else if (ch === "," && !inQuotes) {
      const trimmed = current.trim();
      if (trimmed) tokens.push(trimmed);
      current = "";
    } else {
      current += ch;
    }
  }

  const tail = current.trim();
  if (tail) tokens.push(tail);
  return tokens;
}

/**
 * Performs RFC 9110 weak entity-tag comparison against `If-None-Match`.
 */
export function matchesIfNoneMatch(
  headerValue: string | null | undefined,
  currentEtag: string,
): boolean {
  const candidates = parseIfNoneMatch(headerValue);
  if (candidates.length === 0) return false;

  const targetOpaque = extractOpaqueEtag(currentEtag);
  if (targetOpaque === null) return false;

  return candidates.some((candidate) => {
    if (candidate === "*") return true;
    const candidateOpaque = extractOpaqueEtag(candidate);
    return candidateOpaque !== null && candidateOpaque === targetOpaque;
  });
}

function toPlainHeaders(
  input: HeadersInit | undefined,
  extra: Record<string, string>,
  stripEntityHeaders: boolean,
): Record<string, string> {
  const out: Record<string, string> = {};
  const setCaseInsensitive = (key: string, value: string) => {
    const lower = key.toLowerCase();
    for (const existingKey of Object.keys(out)) {
      if (existingKey.toLowerCase() === lower) {
        delete out[existingKey];
      }
    }
    out[key] = value;
  };

  if (input) {
    new Headers(input).forEach((value, key) => {
      setCaseInsensitive(key, value);
    });
  }

  for (const [key, value] of Object.entries(extra)) {
    setCaseInsensitive(key, value);
  }

  // Merge Vary safely without duplicating Cookie / Authorization
  let existingVary = "";
  for (const key of Object.keys(out)) {
    if (key.toLowerCase() === "vary") {
      existingVary = out[key]!;
      delete out[key];
    }
  }
  const varyParts = existingVary
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  const varyLower = new Set(varyParts.map((p) => p.toLowerCase()));
  for (const required of ["Cookie", "Authorization"]) {
    if (!varyLower.has(required.toLowerCase())) {
      varyParts.push(required);
    }
  }
  out["Vary"] = varyParts.join(", ");

  if (stripEntityHeaders) {
    for (const key of Object.keys(out)) {
      const lower = key.toLowerCase();
      if (lower === "content-type" || lower === "content-disposition") {
        delete out[key];
      }
    }
  }

  return out;
}

/**
 * Returns `304 Not Modified` when `If-None-Match` matches the weak ETag of the
 * payload, or a `200` JSON response with `ETag` and `Cache-Control: private, no-cache`.
 */
export function conditionalJsonResponse(
  req: Pick<Request, "headers">,
  body: unknown,
  options: ConditionalJsonOptions = {},
): NextResponse {
  const etag = generateWeakEtag(options.etagPayload !== undefined ? options.etagPayload : body);
  const ifNoneMatch = req.headers.get("if-none-match");
  const normalizedVary = normalizeVaryHeader(
    options.headers instanceof Headers
      ? options.headers.get("vary")
      : options.headers && !Array.isArray(options.headers)
        ? ((options.headers as Record<string, string>)["Vary"] ??
          (options.headers as Record<string, string>)["vary"])
        : undefined,
  );

  if (matchesIfNoneMatch(ifNoneMatch, etag)) {
    const headers304 = toPlainHeaders(
      options.headers,
      {
        ETag: etag,
        "Cache-Control": PRIVATE_CACHE_CONTROL,
        Vary: normalizedVary,
      },
      true,
    );
    return new NextResponse(null, { status: 304, headers: headers304 });
  }

  const headers200 = toPlainHeaders(
    options.headers,
    {
      ETag: etag,
      "Cache-Control": PRIVATE_CACHE_CONTROL,
      Vary: normalizedVary,
    },
    false,
  );

  if (options.rawBody !== undefined) {
    const hasContentType = Object.keys(headers200).some((k) => k.toLowerCase() === "content-type");
    if (!hasContentType) {
      headers200["Content-Type"] = "application/json; charset=utf-8";
    }
    return new NextResponse(options.rawBody, {
      status: options.status ?? 200,
      headers: headers200,
    });
  }

  return NextResponse.json(body, {
    status: options.status ?? 200,
    headers: headers200,
  });
}

/**
 * Evaluates an `If-Match` precondition header against a strong entity tag.
 */
export function checkIfMatchPrecondition(input: {
  ifMatchHeader: string | null | undefined;
  currentStrongEtag: string;
  requireHeader?: boolean;
}): IfMatchEvaluationResult {
  return evaluateIfMatchPrecondition(input);
}
