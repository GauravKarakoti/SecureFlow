/**
 * Cross-origin request (CSRF) protection helpers for mutating HTTP routes and
 * state-changing Next.js Server Actions.
 *
 * Safe methods (`GET`, `HEAD`, `OPTIONS`) pass through untouched. Browser-initiated
 * mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) carrying a cross-origin
 * `Origin` header, `Origin: null`, or `Sec-Fetch-Site: cross-site` are rejected.
 */

export const SAFE_HTTP_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
import {
  verifyOriginBoundDoubleSubmitCsrf,
  type CsrfOriginBoundInput,
  type CsrfOriginBoundResult,
} from "./csp-csrf-guard";
export const MUTATING_HTTP_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export interface CrossOriginCheckResult {
  allowed: boolean;
  reason:
    | "safe_method"
    | "same_origin"
    | "no_browser_origin"
    | "null_origin"
    | "invalid_origin"
    | "cross_origin"
    | "cross_site_fetch_metadata";
  status?: 403;
  origin?: string;
}

export interface CrossOriginCheckOptions {
  requestUrl?: string;
  allowedOrigins?: readonly string[];
  env?: Record<string, string | undefined>;
}

function normalizeHeaderToken(value: string | null | undefined): string | null {
  if (!value) return null;
  const first = value.split(",")[0]?.trim();
  return first ? first : null;
}

function toOrigin(raw: string | undefined | null): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.origin === "null") return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

export function isSafeHttpMethod(method: string | undefined | null): boolean {
  if (!method) return true;
  return SAFE_HTTP_METHODS.has(method.trim().toUpperCase());
}

/**
 * Collects trusted same-origin values for a request based on its URL,
 * `Host` / `X-Forwarded-Proto` headers, and configured app/auth URLs.
 */
export function buildAllowedSameOrigins(
  headers: Headers,
  options: CrossOriginCheckOptions = {},
): Set<string> {
  const allowed = new Set<string>();
  const env = options.env ?? process.env;

  const urlOrigin = toOrigin(options.requestUrl);
  if (urlOrigin) {
    allowed.add(urlOrigin);
  }

  let fallbackProtocol = "https:";
  if (options.requestUrl) {
    try {
      fallbackProtocol = new URL(options.requestUrl).protocol;
    } catch {
      // Keep default protocol
    }
  }

  const forwardedProto = normalizeHeaderToken(headers.get("x-forwarded-proto"));
  const resolvedProto =
    forwardedProto === "http" || forwardedProto === "https"
      ? `${forwardedProto}:`
      : fallbackProtocol;

  const host = normalizeHeaderToken(headers.get("host"));
  if (host) {
    const hostOrigin = toOrigin(`${resolvedProto}//${host}`);
    if (hostOrigin) {
      allowed.add(hostOrigin);
    }
  }

  for (const key of ["AUTH_URL", "NEXTAUTH_URL", "NEXT_PUBLIC_APP_URL"] as const) {
    const envOrigin = toOrigin(env[key]?.trim());
    if (envOrigin) {
      allowed.add(envOrigin);
    }
  }

  if (options.allowedOrigins) {
    for (const candidate of options.allowedOrigins) {
      const origin = toOrigin(candidate);
      if (origin) {
        allowed.add(origin);
      }
    }
  }

  return allowed;
}

/**
 * Verifies a browser-supplied header set (`Origin`, `Sec-Fetch-Site`, `Host`)
 * for state-changing operations such as Server Actions or mutating API calls.
 */
export function verifySameOriginHeaders(
  headers: Headers,
  options: CrossOriginCheckOptions = {},
): CrossOriginCheckResult {
  const allowedOrigins = buildAllowedSameOrigins(headers, options);
  const originHeader = headers.get("origin")?.trim();

  if (originHeader !== undefined) {
    if (!originHeader || originHeader.toLowerCase() === "null") {
      return { allowed: false, reason: "null_origin", status: 403, origin: originHeader };
    }

    const parsedOrigin = toOrigin(originHeader);
    if (!parsedOrigin) {
      return { allowed: false, reason: "invalid_origin", status: 403, origin: originHeader };
    }

    if (!allowedOrigins.has(parsedOrigin)) {
      return { allowed: false, reason: "cross_origin", status: 403, origin: parsedOrigin };
    }
  }

  const secFetchSite = normalizeHeaderToken(headers.get("sec-fetch-site"))?.toLowerCase();
  if (secFetchSite === "cross-site") {
    return { allowed: false, reason: "cross_site_fetch_metadata", status: 403 };
  }

  if (!originHeader && !secFetchSite) {
    return { allowed: true, reason: "no_browser_origin" };
  }

  return { allowed: true, reason: "same_origin" };
}

/**
 * Verifies that mutating HTTP requests (`POST`, `PUT`, `PATCH`, `DELETE`, etc.)
 * do not originate from a cross-origin context. Safe methods (`GET`, `HEAD`,
 * `OPTIONS`) are always allowed.
 */
export function verifySameOriginRequest(
  request: { method: string; url?: string; headers: Headers },
  options: CrossOriginCheckOptions = {},
): CrossOriginCheckResult {
  if (isSafeHttpMethod(request.method)) {
    return { allowed: true, reason: "safe_method" };
  }

  return verifySameOriginHeaders(request.headers, {
    ...options,
    requestUrl: options.requestUrl ?? request.url,
  });
}

/**
 * Direct Server Action same-origin guard using Next.js `headers()`.
 * Throws an error if the action is invoked with cross-origin browser headers.
 */
export async function assertSameOriginServerAction(
  options: CrossOriginCheckOptions = {},
): Promise<void> {
  const { headers } = await import("next/headers");
  const requestHeaders = await headers();
  const check = verifySameOriginHeaders(requestHeaders, options);
  if (!check.allowed) {
    throw new Error(`Forbidden: cross-origin server action rejected (${check.reason})`);
  }
}

export function verifyOriginBoundCsrf(
  input: CsrfOriginBoundInput,
): CsrfOriginBoundResult {
  return verifyOriginBoundDoubleSubmitCsrf(input);
}
