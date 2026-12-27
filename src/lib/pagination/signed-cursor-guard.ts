import crypto from "node:crypto";

export type SignedCursorFailureCode =
  | "MALFORMED_CURSOR"
  | "TAMPERED_SIGNATURE"
  | "SCOPE_MISMATCH"
  | "CURSOR_EXPIRED";

export interface ScopedSignedCursorResult<T> {
  valid: boolean;
  payload?: T;
  code?: SignedCursorFailureCode;
}

export function clampPaginationLimit(
  rawLimit: unknown,
  options: { min?: number; max?: number; defaultLimit?: number } = {},
): number {
  const min = Math.max(1, Math.floor(options.min ?? 1));
  const max = Math.max(min, Math.floor(options.max ?? 100));
  const def = Math.min(max, Math.max(min, Math.floor(options.defaultLimit ?? 20)));

  if (rawLimit === null || rawLimit === undefined || rawLimit === "") return def;
  const num = typeof rawLimit === "number" ? rawLimit : Number(String(rawLimit).trim());
  if (!Number.isFinite(num)) return def;
  return Math.max(min, Math.min(max, Math.floor(num)));
}

export function encodeScopeBoundCursor<T>(
  payload: T,
  secret: string,
  options: { scope: string; ttlMs?: number; nowMs?: number },
): string {
  if (!secret || secret.length < 16) {
    throw new Error("Cursor signing secret must be at least 16 characters.");
  }
  const nowMs = options.nowMs ?? Date.now();
  const envelope = {
    v: 1,
    scope: options.scope,
    ...(options.ttlMs ? { exp: nowMs + Math.max(1000, options.ttlMs) } : {}),
    payload,
  };
  const encodedBody = Buffer.from(JSON.stringify(envelope), "utf8").toString("base64url");
  const sig = crypto
    .createHmac("sha256", secret)
    .update(encodedBody, "utf8")
    .digest("base64url");
  return `${encodedBody}.${sig}`;
}

export function decodeAndVerifyScopeBoundCursor<T>(
  token: string | null | undefined,
  secret: string,
  options: { expectedScope: string; nowMs?: number },
): ScopedSignedCursorResult<T> {
  if (!token || typeof token !== "string") {
    return { valid: false, code: "MALFORMED_CURSOR" };
  }
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { valid: false, code: "MALFORMED_CURSOR" };
  }
  const [encodedBody, providedSig] = parts;
  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(encodedBody, "utf8")
    .digest("base64url");

  const bufProvided = Buffer.from(providedSig, "utf8");
  const bufExpected = Buffer.from(expectedSig, "utf8");
  if (bufProvided.length !== bufExpected.length || !crypto.timingSafeEqual(bufProvided, bufExpected)) {
    return { valid: false, code: "TAMPERED_SIGNATURE" };
  }

  let parsed: { v?: number; scope?: string; exp?: number; payload?: T };
  try {
    parsed = JSON.parse(Buffer.from(encodedBody, "base64url").toString("utf8"));
  } catch {
    return { valid: false, code: "MALFORMED_CURSOR" };
  }

  if (!parsed || parsed.v !== 1 || parsed.payload === undefined) {
    return { valid: false, code: "MALFORMED_CURSOR" };
  }
  if (parsed.scope !== options.expectedScope) {
    return { valid: false, code: "SCOPE_MISMATCH" };
  }
  const nowMs = options.nowMs ?? Date.now();
  if (typeof parsed.exp === "number" && nowMs > parsed.exp) {
    return { valid: false, code: "CURSOR_EXPIRED" };
  }

  return { valid: true, payload: parsed.payload };
}
