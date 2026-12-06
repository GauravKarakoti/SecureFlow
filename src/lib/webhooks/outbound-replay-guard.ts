import crypto from "node:crypto";

export const OUTBOUND_SIGNATURE_V2_HEADER = "X-SecureFlow-Signature-V2";
export const OUTBOUND_NONCE_HEADER = "X-SecureFlow-Nonce";

export interface VersionedSignatureResult {
  header: string;
  timestampSeconds: number;
  nonce: string;
  v1: string;
}

export interface ReplayNonceCache {
  checkAndRecord: (
    nonce: string,
    nowSeconds?: number,
  ) => { ok: boolean; reason?: "REPLAYED_NONCE" };
  size: () => number;
}

export function createReplayNonceCache(options?: {
  maxEntries?: number;
  ttlSeconds?: number;
}): ReplayNonceCache {
  const maxEntries = Math.max(1, Math.floor(options?.maxEntries ?? 1000));
  const ttlSeconds = Math.max(1, Math.floor(options?.ttlSeconds ?? 300));
  const seen = new Map<string, number>();

  function prune(nowSeconds: number) {
    for (const [key, expiresAt] of seen.entries()) {
      if (expiresAt <= nowSeconds) {
        seen.delete(key);
      }
    }
    while (seen.size >= maxEntries) {
      const oldestKey = seen.keys().next().value;
      if (oldestKey === undefined) break;
      seen.delete(oldestKey);
    }
  }

  return {
    checkAndRecord(nonce: string, nowSeconds: number = Math.floor(Date.now() / 1000)) {
      prune(nowSeconds);
      if (seen.has(nonce)) {
        return { ok: false, reason: "REPLAYED_NONCE" };
      }
      seen.set(nonce, nowSeconds + ttlSeconds);
      return { ok: true };
    },
    size() {
      return seen.size;
    },
  };
}

function computeV1Digest(args: {
  timestampSeconds: number;
  nonce: string;
  eventId: string;
  payload: string;
  secret: string;
}): string {
  const canonical = `${args.timestampSeconds}.${args.nonce}.${args.eventId}.${args.payload}`;
  return crypto.createHmac("sha256", args.secret).update(canonical).digest("hex");
}

function constantTimeHexEqual(aHex: string, bHex: string): boolean {
  if (aHex.length !== bHex.length || !/^[0-9a-f]+$/i.test(aHex) || !/^[0-9a-f]+$/i.test(bHex)) {
    return false;
  }
  const bufA = Buffer.from(aHex, "hex");
  const bufB = Buffer.from(bHex, "hex");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function signVersionedWebhookPayload(args: {
  payload: string;
  secret: string;
  eventId: string;
  timestampSeconds?: number;
  nonce?: string;
}): VersionedSignatureResult {
  const timestampSeconds =
    typeof args.timestampSeconds === "number" && Number.isFinite(args.timestampSeconds)
      ? Math.floor(args.timestampSeconds)
      : Math.floor(Date.now() / 1000);
  const nonce = args.nonce && args.nonce.trim() ? args.nonce.trim() : crypto.randomUUID();
  const v1 = computeV1Digest({
    timestampSeconds,
    nonce,
    eventId: args.eventId,
    payload: args.payload,
    secret: args.secret,
  });

  return {
    header: `t=${timestampSeconds},v1=${v1}`,
    timestampSeconds,
    nonce,
    v1,
  };
}

export function parseVersionedSignatureHeader(
  header: string | null | undefined,
): { timestampSeconds: number; v1: string } | null {
  if (!header || typeof header !== "string") return null;
  let timestampSeconds: number | null = null;
  let v1: string | null = null;

  for (const part of header.split(",")) {
    const [k, v] = part.trim().split("=");
    if (!k || !v) continue;
    if (k === "t") {
      const parsed = Number(v);
      if (Number.isFinite(parsed)) timestampSeconds = Math.floor(parsed);
    } else if (k === "v1") {
      v1 = v.trim();
    }
  }

  if (timestampSeconds === null || !v1) return null;
  return { timestampSeconds, v1 };
}

export function verifyVersionedWebhookSignature(args: {
  payload: string;
  header: string;
  secret: string;
  secondarySecret?: string | null;
  eventId: string;
  nonce: string;
  nowSeconds?: number;
  toleranceSeconds?: number;
  nonceCache?: ReplayNonceCache;
}): {
  valid: boolean;
  reason?:
    | "MALFORMED_HEADER"
    | "MISSING_NONCE"
    | "TIMESTAMP_OUT_OF_WINDOW"
    | "REPLAYED_NONCE"
    | "SIGNATURE_MISMATCH";
  matchedKey?: "primary" | "secondary" | "none";
} {
  const parsed = parseVersionedSignatureHeader(args.header);
  if (!parsed) {
    return { valid: false, reason: "MALFORMED_HEADER", matchedKey: "none" };
  }
  if (!args.nonce || !args.nonce.trim()) {
    return { valid: false, reason: "MISSING_NONCE", matchedKey: "none" };
  }

  const nowSeconds =
    typeof args.nowSeconds === "number" && Number.isFinite(args.nowSeconds)
      ? Math.floor(args.nowSeconds)
      : Math.floor(Date.now() / 1000);
  const toleranceSeconds = args.toleranceSeconds ?? 300;
  if (Math.abs(nowSeconds - parsed.timestampSeconds) > toleranceSeconds) {
    return { valid: false, reason: "TIMESTAMP_OUT_OF_WINDOW", matchedKey: "none" };
  }

  const expectedPrimary = computeV1Digest({
    timestampSeconds: parsed.timestampSeconds,
    nonce: args.nonce.trim(),
    eventId: args.eventId,
    payload: args.payload,
    secret: args.secret,
  });

  let matchedKey: "primary" | "secondary" | "none" = "none";
  if (constantTimeHexEqual(parsed.v1, expectedPrimary)) {
    matchedKey = "primary";
  } else if (args.secondarySecret) {
    const expectedSecondary = computeV1Digest({
      timestampSeconds: parsed.timestampSeconds,
      nonce: args.nonce.trim(),
      eventId: args.eventId,
      payload: args.payload,
      secret: args.secondarySecret,
    });
    if (constantTimeHexEqual(parsed.v1, expectedSecondary)) {
      matchedKey = "secondary";
    }
  }

  if (matchedKey === "none") {
    return { valid: false, reason: "SIGNATURE_MISMATCH", matchedKey: "none" };
  }

  if (args.nonceCache) {
    const nonceCheck = args.nonceCache.checkAndRecord(args.nonce.trim(), nowSeconds);
    if (!nonceCheck.ok) {
      return { valid: false, reason: "REPLAYED_NONCE", matchedKey };
    }
  }

  return { valid: true, matchedKey };
}
