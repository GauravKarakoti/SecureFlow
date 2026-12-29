import crypto from "node:crypto";

export interface StrictCspNonceResult {
  valid: boolean;
  reason?: "NONCE_TOO_SHORT" | "UNSAFE_SOURCE_BLOCKED";
  csp?: string;
}

export interface CsrfOriginBoundInput {
  cookieToken: string | null | undefined;
  headerToken: string | null | undefined;
  origin: string | null | undefined;
  expectedOrigin: string;
  sessionId: string;
  secret: string;
}

export interface CsrfOriginBoundResult {
  valid: boolean;
  reason:
    | "VALID"
    | "ORIGIN_MISMATCH"
    | "MISSING_TOKEN"
    | "TOKEN_MISMATCH"
    | "INVALID_SESSION_BINDING";
}

export function validateCspNonceEntropy(nonce: string): boolean {
  const trimmed = nonce.trim();
  // base64url of >= 16 bytes has at least 22 chars; reject whitespace/quotes/semicolons
  return /^[A-Za-z0-9_-]{22,}$/.test(trimmed);
}

export function buildSessionBoundCsrfToken(
  rawNonce: string,
  sessionId: string,
  secret: string,
): string {
  const sig = crypto
    .createHmac("sha256", secret)
    .update(`${sessionId}:${rawNonce}`, "utf8")
    .digest("base64url");
  return `${rawNonce}.${sig}`;
}

export function verifyOriginBoundDoubleSubmitCsrf(
  input: CsrfOriginBoundInput,
): CsrfOriginBoundResult {
  const reqOrigin = input.origin?.trim();
  const expectedOrigin = input.expectedOrigin.trim();
  if (!reqOrigin || reqOrigin !== expectedOrigin) {
    return { valid: false, reason: "ORIGIN_MISMATCH" };
  }

  const cookieTok = input.cookieToken?.trim();
  const headerTok = input.headerToken?.trim();
  if (!cookieTok || !headerTok) {
    return { valid: false, reason: "MISSING_TOKEN" };
  }

  const bufCookie = Buffer.from(cookieTok, "utf8");
  const bufHeader = Buffer.from(headerTok, "utf8");
  if (bufCookie.length !== bufHeader.length || !crypto.timingSafeEqual(bufCookie, bufHeader)) {
    return { valid: false, reason: "TOKEN_MISMATCH" };
  }

  const dotIdx = headerTok.indexOf(".");
  if (dotIdx <= 0) {
    return { valid: false, reason: "INVALID_SESSION_BINDING" };
  }

  const rawNonce = headerTok.slice(0, dotIdx);
  const expectedToken = buildSessionBoundCsrfToken(rawNonce, input.sessionId, input.secret);
  const bufExpected = Buffer.from(expectedToken, "utf8");
  if (bufHeader.length !== bufExpected.length || !crypto.timingSafeEqual(bufHeader, bufExpected)) {
    return { valid: false, reason: "INVALID_SESSION_BINDING" };
  }

  return { valid: true, reason: "VALID" };
}
