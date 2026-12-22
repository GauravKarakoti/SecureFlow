import { createHmac, timingSafeEqual } from "node:crypto";

export interface SignedCursorItem {
  createdAt?: Date | string;
  timestamp?: Date | string;
  id: string;
}

export interface VerifiedCursorPayload {
  createdAt: Date;
  id: string;
  expiresAtMs: number | null;
}

export type CursorVerifyFailureReason =
  | "MISSING"
  | "MALFORMED"
  | "INVALID_SIGNATURE"
  | "EXPIRED";

export interface CursorVerificationResult {
  valid: boolean;
  cursor: VerifiedCursorPayload | null;
  reason?: CursorVerifyFailureReason;
}

function computeHmacSignature(payloadB64: string, secret: string): string {
  return createHmac("sha256", secret).update(payloadB64, "utf8").digest("base64url");
}

function constantTimeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Signs a pagination cursor payload (`createdAt`, `id`, optional `ttlMs`) using
 * HMAC-SHA256 in `<base64url_payload>.<base64url_sig>` format.
 */
export function signPaginationCursor(
  item: SignedCursorItem,
  secret: string,
  options: { ttlMs?: number; nowMs?: number } = {},
): string {
  const rawDate = item.createdAt ?? item.timestamp;
  const dateStr =
    rawDate instanceof Date
      ? rawDate.toISOString()
      : new Date(rawDate ?? Date.now()).toISOString();
  const nowMs = options.nowMs ?? Date.now();
  const exp =
    typeof options.ttlMs === "number" && options.ttlMs > 0
      ? nowMs + Math.floor(options.ttlMs)
      : null;

  const payload = {
    createdAt: dateStr,
    id: item.id,
    ...(exp !== null ? { exp } : {}),
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = computeHmacSignature(payloadB64, secret);
  return `${payloadB64}.${sig}`;
}

/**
 * Verifies a signed pagination cursor in constant time and checks optional
 * expiration timestamps before returning decoded cursor coordinates.
 */
export function verifyPaginationCursor(
  token: string | null | undefined,
  secret: string,
  options: { nowMs?: number } = {},
): CursorVerificationResult {
  if (!token || typeof token !== "string") {
    return { valid: false, cursor: null, reason: "MISSING" };
  }

  const dotIdx = token.indexOf(".");
  if (dotIdx <= 0 || dotIdx === token.length - 1 || token.indexOf(".", dotIdx + 1) !== -1) {
    return { valid: false, cursor: null, reason: "MALFORMED" };
  }

  const payloadB64 = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  const expectedSig = computeHmacSignature(payloadB64, secret);

  if (!constantTimeEqualStrings(sig, expectedSig)) {
    return { valid: false, cursor: null, reason: "INVALID_SIGNATURE" };
  }

  try {
    const raw = Buffer.from(payloadB64, "base64url").toString("utf8");
    const parsed = JSON.parse(raw) as {
      createdAt?: string;
      id?: string;
      exp?: number;
    };
    if (!parsed.id || !parsed.createdAt) {
      return { valid: false, cursor: null, reason: "MALFORMED" };
    }
    const createdAt = new Date(parsed.createdAt);
    if (Number.isNaN(createdAt.getTime())) {
      return { valid: false, cursor: null, reason: "MALFORMED" };
    }

    const nowMs = options.nowMs ?? Date.now();
    const expiresAtMs = typeof parsed.exp === "number" ? parsed.exp : null;
    if (expiresAtMs !== null && nowMs > expiresAtMs) {
      return { valid: false, cursor: null, reason: "EXPIRED" };
    }

    return {
      valid: true,
      cursor: {
        createdAt,
        id: String(parsed.id),
        expiresAtMs,
      },
    };
  } catch {
    return { valid: false, cursor: null, reason: "MALFORMED" };
  }
}

/**
 * Formats standardized deprecation metadata headers (RFC 8594 Sunset + Deprecation).
 */
export function buildStandardDeprecationHeaders(options: {
  sunset?: Date | string;
  deprecationDate?: Date | string | boolean;
}): Record<string, string> {
  const headers: Record<string, string> = {};
  if (options.deprecationDate instanceof Date || typeof options.deprecationDate === "string") {
    const d = new Date(options.deprecationDate);
    headers["Deprecation"] = Number.isNaN(d.getTime()) ? "true" : `@${Math.floor(d.getTime() / 1000)}`;
  } else if (options.deprecationDate !== false) {
    headers["Deprecation"] = "true";
  }

  if (options.sunset) {
    const s = new Date(options.sunset);
    if (!Number.isNaN(s.getTime())) {
      headers["Sunset"] = s.toUTCString();
    }
  }

  return headers;
}
