import { randomBytes } from "node:crypto";
import { validateCspNonceEntropy, type StrictCspNonceResult } from "./csp-csrf-guard";

export type SecurityHeaderProfile = "ui" | "api";

export interface CspBuilderOptions {
  profile: SecurityHeaderProfile;
  nonce?: string;
  connectSrc?: string[];
  imgSrc?: string[];
  fontSrc?: string[];
  reportUri?: string;
  allowUpgradeInsecureRequests?: boolean;
}

export interface SecurityHeadersOptions extends Omit<CspBuilderOptions, "profile"> {
  profile?: SecurityHeaderProfile;
  hstsMaxAgeSeconds?: number;
  includeSubDomains?: boolean;
  preloadHsts?: boolean;
  exposeNonceHeader?: boolean;
}

export interface BuiltSecurityHeaders {
  nonce: string;
  csp: string;
  headers: Record<string, string>;
}

const MIN_NONCE_BYTES = 16; // 128 bits

/**
 * Generates a cryptographically random base64url-encoded CSP nonce
 * with at least 128 bits of entropy.
 */
export function generateCspNonce(byteLength = MIN_NONCE_BYTES): string {
  const bytes = Math.max(MIN_NONCE_BYTES, Math.floor(byteLength));
  return randomBytes(bytes).toString("base64url");
}

function dedupeTokens(tokens: string[]): string[] {
  return Array.from(new Set(tokens.map((t) => t.trim()).filter(Boolean)));
}

/**
 * Builds a strict Content-Security-Policy header string tailored to
 * either UI document responses (nonce-gated scripts) or API JSON responses
 * (`default-src 'none'`).
 */
export function buildContentSecurityPolicy(options: CspBuilderOptions): string {
  if (options.profile === "api") {
    const directives = [
      "default-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
      "object-src 'none'",
    ];
    if (options.reportUri) {
      directives.push(`report-uri ${options.reportUri}`);
    }
    return directives.join("; ");
  }

  const nonce = options.nonce ?? generateCspNonce();
  const scriptSrc = ["'self'", `'nonce-${nonce}'`, "'strict-dynamic'"];
  const styleSrc = ["'self'", "'unsafe-inline'"];
  const imgSrc = dedupeTokens(["'self'", "data:", "blob:", ...(options.imgSrc ?? [])]);
  const fontSrc = dedupeTokens(["'self'", "data:", ...(options.fontSrc ?? [])]);
  const connectSrc = dedupeTokens(["'self'", ...(options.connectSrc ?? [])]);

  const directives = [
    "default-src 'self'",
    `script-src ${scriptSrc.join(" ")}`,
    `style-src ${styleSrc.join(" ")}`,
    `img-src ${imgSrc.join(" ")}`,
    `font-src ${fontSrc.join(" ")}`,
    `connect-src ${connectSrc.join(" ")}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ];

  if (options.allowUpgradeInsecureRequests) {
    directives.push("upgrade-insecure-requests");
  }
  if (options.reportUri) {
    directives.push(`report-uri ${options.reportUri}`);
  }

  return directives.join("; ");
}

/**
 * Builds a complete set of strict HTTP security headers including
 * Content-Security-Policy, Strict-Transport-Security, Permissions-Policy,
 * and X-Content-Type-Options.
 */
export function buildStrictSecurityHeaders(
  options: SecurityHeadersOptions = {},
): BuiltSecurityHeaders {
  const profile: SecurityHeaderProfile = options.profile ?? "ui";
  const nonce = options.nonce ?? generateCspNonce();
  const csp = buildContentSecurityPolicy({
    profile,
    nonce,
    connectSrc: options.connectSrc,
    imgSrc: options.imgSrc,
    fontSrc: options.fontSrc,
    reportUri: options.reportUri,
    allowUpgradeInsecureRequests: options.allowUpgradeInsecureRequests,
  });

  const maxAge = Math.max(0, Math.floor(options.hstsMaxAgeSeconds ?? 63_072_000));
  const hstsParts = [`max-age=${maxAge}`];
  if (options.includeSubDomains !== false) {
    hstsParts.push("includeSubDomains");
  }
  if (options.preloadHsts) {
    hstsParts.push("preload");
  }

  const headers: Record<string, string> = {
    "Content-Security-Policy": csp,
    "Strict-Transport-Security": hstsParts.join("; "),
    "Permissions-Policy":
      "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
  };

  if (options.exposeNonceHeader && profile === "ui") {
    headers["X-CSP-Nonce"] = nonce;
  }

  return { nonce, csp, headers };
}

export interface HeaderMutableResponse {
  headers?: {
    get?(name: string): string | null;
    set(name: string, value: string): void;
  };
}

/**
 * Applies strict security headers onto a Response / NextResponse instance
 * without overwriting headers that were already explicitly customized.
 */
export function applySecurityHeaders<T extends HeaderMutableResponse>(
  response: T,
  options: SecurityHeadersOptions = {},
): { response: T; nonce: string } {
  const built = buildStrictSecurityHeaders(options);
  if (response?.headers && typeof response.headers.set === "function") {
    for (const [key, value] of Object.entries(built.headers)) {
      const existing =
        typeof response.headers.get === "function" ? response.headers.get(key) : null;
      if (!existing) {
        response.headers.set(key, value);
      }
    }
  }
  return { response, nonce: built.nonce };
}

export function validateAndBuildStrictCspHeader(
  options: Omit<CspBuilderOptions, "profile"> & { profile?: SecurityHeaderProfile } = {},
): StrictCspNonceResult {
  const nonce = options.nonce ?? generateCspNonce();
  if (options.nonce !== undefined && !validateCspNonceEntropy(nonce)) {
    return { valid: false, reason: "NONCE_TOO_SHORT" };
  }
  const allSources = [
    ...(options.connectSrc ?? []),
    ...(options.imgSrc ?? []),
    ...(options.fontSrc ?? []),
  ];
  if (allSources.some((s) => /unsafe-inline|unsafe-eval/i.test(s))) {
    return { valid: false, reason: "UNSAFE_SOURCE_BLOCKED" };
  }
  return {
    valid: true,
    csp: buildContentSecurityPolicy({
      ...options,
      profile: options.profile ?? "ui",
      nonce,
    }),
  };
}
