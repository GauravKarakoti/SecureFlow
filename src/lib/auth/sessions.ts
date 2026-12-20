import { randomUUID } from "node:crypto";
import prisma from "@/lib/prisma";
import { redis } from "@/lib/redis";
import { getClientIp, normalizeIp, UNKNOWN_CLIENT_IP } from "@/lib/client-ip";

export const SESSION_TTL_SECONDS = 365 * 24 * 60 * 60; // 1 year
export const SESSION_TOUCH_INTERVAL_MS = 60_000; // Update lastSeenAt at most once per minute

const REVOKED_SESSION_PREFIX = "secureflow:revoked-session:";
const REVOKED_ALL_BEFORE_PREFIX = "secureflow:revoked-user-before:";

const globalForSessions = globalThis as typeof globalThis & {
  __secureflowRevokedSessions?: Set<string>;
  __secureflowUserRevokedBefore?: Map<string, number>;
};

const localRevokedSessions =
  globalForSessions.__secureflowRevokedSessions ??
  (globalForSessions.__secureflowRevokedSessions = new Set<string>());

const localUserRevokedBefore =
  globalForSessions.__secureflowUserRevokedBefore ??
  (globalForSessions.__secureflowUserRevokedBefore = new Map<string, number>());

export function _clearSessionRevocationCachesForTest(): void {
  localRevokedSessions.clear();
  localUserRevokedBefore.clear();
}

/**
 * Truncates an IPv4 (/24) or IPv6 (/48) address so full client IP addresses are
 * never persisted in session metadata (#2729).
 */
export function maskIpPrefix(rawIp: string | null | undefined): string | null {
  const normalized = normalizeIp(rawIp);
  if (!normalized || normalized === UNKNOWN_CLIENT_IP) {
    return null;
  }

  // IPv4 dotted quad -> keep first 3 octets (/24)
  const ipv4Parts = normalized.split(".");
  if (ipv4Parts.length === 4 && ipv4Parts.every((p) => /^\d{1,3}$/.test(p))) {
    return `${ipv4Parts[0]}.${ipv4Parts[1]}.${ipv4Parts[2]}.0/24`;
  }

  // IPv6 -> expand "::" and keep first 3 16-bit hextets (/48)
  if (normalized.includes(":")) {
    const clean = normalized.split("%")[0];
    const [headRaw, tailRaw] = clean.split("::");
    const head = headRaw ? headRaw.split(":").filter(Boolean) : [];
    const tail = tailRaw ? tailRaw.split(":").filter(Boolean) : [];
    const missing = Math.max(0, 8 - head.length - tail.length);
    const full = [...head, ...Array(missing).fill("0"), ...tail].slice(0, 8);
    if (full.length >= 3) {
      return `${full[0]}:${full[1]}:${full[2]}::/48`;
    }
  }

  return null;
}

/**
 * Summarizes a User-Agent header into an approximate browser + OS label so verbose
 * raw device fingerprints are not stored (#2729).
 */
export function summarizeUserAgent(rawUa: string | null | undefined): string {
  const ua = String(rawUa ?? "").trim();
  if (!ua) return "Unknown device";

  const lower = ua.toLowerCase();

  if (lower.startsWith("curl/") || lower.includes("postman") || lower.includes("httpie")) {
    return "CLI / HTTP client";
  }

  let browser = "Browser";
  if (lower.includes("edg/") || lower.includes("edge/")) browser = "Edge";
  else if (lower.includes("opr/") || lower.includes("opera")) browser = "Opera";
  else if (lower.includes("firefox/") || lower.includes("fxios/")) browser = "Firefox";
  else if (lower.includes("chrome/") || lower.includes("crios/")) browser = "Chrome";
  else if (lower.includes("safari/")) browser = "Safari";

  let os = "Unknown OS";
  if (lower.includes("iphone") || lower.includes("ipad") || lower.includes("ios")) os = "iOS";
  else if (lower.includes("android")) os = "Android";
  else if (lower.includes("cros")) os = "ChromeOS";
  else if (lower.includes("windows")) os = "Windows";
  else if (lower.includes("mac os x") || lower.includes("macintosh")) os = "macOS";
  else if (lower.includes("linux")) os = "Linux";

  if (browser === "Browser" && os === "Unknown OS") {
    return "Unknown device";
  }

  return os === "Unknown OS" ? browser : `${browser} on ${os}`;
}

function getHeaderValue(
  headers: Headers | { get: (name: string) => string | null } | null | undefined,
  name: string,
): string | null {
  if (!headers || typeof headers.get !== "function") return null;
  try {
    return headers.get(name);
  } catch {
    return null;
  }
}

export function extractSessionRequestMetadata(
  headers: Headers | { get: (name: string) => string | null } | null | undefined,
): { userAgent: string; ipPrefix: string | null } {
  const rawUa = getHeaderValue(headers, "user-agent");
  let rawIp: string | null = null;
  if (headers && typeof headers.get === "function") {
    try {
      rawIp = getClientIp(headers as Headers);
    } catch {
      rawIp = null;
    }
  }
  return {
    userAgent: summarizeUserAgent(rawUa),
    ipPrefix: maskIpPrefix(rawIp),
  };
}

export interface CreatedUserSession {
  sessionId: string;
  userAgent: string;
  ipPrefix: string | null;
  createdAt: Date;
  lastSeenAt: Date;
  expires: Date;
}

export interface ActiveSessionView {
  id: string;
  userAgent: string;
  ipPrefix: string | null;
  createdAt: Date | string;
  lastSeenAt: Date | string;
  expires: Date | string;
  isCurrent: boolean;
}

/**
 * Creates a tracked user session row on sign-in with approximate UA and masked IP prefix.
 */
export async function createUserSessionRecord(input: {
  userId: string;
  headers?: Headers | { get: (name: string) => string | null } | null;
  userAgent?: string | null;
  clientIp?: string | null;
  ttlSeconds?: number;
  nowMs?: number;
  db?: typeof prisma;
}): Promise<CreatedUserSession> {
  const nowMs = input.nowMs ?? Date.now();
  const ttlSeconds = input.ttlSeconds ?? SESSION_TTL_SECONDS;
  const db = input.db ?? prisma;

  const fromHeaders = extractSessionRequestMetadata(input.headers);
  const userAgent =
    input.userAgent !== undefined ? summarizeUserAgent(input.userAgent) : fromHeaders.userAgent;
  const ipPrefix =
    input.clientIp !== undefined ? maskIpPrefix(input.clientIp) : fromHeaders.ipPrefix;

  const sessionId = randomUUID();
  const createdAt = new Date(nowMs);
  const lastSeenAt = createdAt;
  const expires = new Date(nowMs + ttlSeconds * 1000);

  if (typeof (db as any)?.session?.create === "function") {
    try {
      await (db as any).session.create({
        data: {
          sessionToken: sessionId,
          userId: input.userId,
          expires,
          userAgent,
          ipPrefix,
          lastSeenAt,
          revokedAt: null,
          createdAt,
        },
      });
    } catch {
      // Non-fatal: still return the session descriptor so transient DB issues don't break login
    }
  }

  return { sessionId, userAgent, ipPrefix, createdAt, lastSeenAt, expires };
}

export async function markSessionIdRevoked(sessionId: string): Promise<void> {
  if (!sessionId) return;
  localRevokedSessions.add(sessionId);
  try {
    if (redis) {
      await redis.set(`${REVOKED_SESSION_PREFIX}${sessionId}`, "1", "EX", SESSION_TTL_SECONDS);
    }
  } catch {
    // Non-fatal
  }
}

export async function isSessionIdRevokedInCache(sessionId: string): Promise<boolean> {
  if (!sessionId) return false;
  if (localRevokedSessions.has(sessionId)) return true;
  try {
    if (redis) {
      const val = await redis.get(`${REVOKED_SESSION_PREFIX}${sessionId}`);
      if (val === "1") {
        localRevokedSessions.add(sessionId);
        return true;
      }
    }
  } catch {
    // Non-fatal
  }
  return false;
}

export async function markAllUserTokensRevokedBefore(
  userId: string,
  revokedAtMs: number = Date.now(),
): Promise<void> {
  if (!userId) return;
  const existing = localUserRevokedBefore.get(userId) ?? 0;
  const effectiveMs = Math.max(existing, revokedAtMs);
  localUserRevokedBefore.set(userId, effectiveMs);
  try {
    if (redis) {
      await redis.set(
        `${REVOKED_ALL_BEFORE_PREFIX}${userId}`,
        String(effectiveMs),
        "EX",
        SESSION_TTL_SECONDS,
      );
    }
  } catch {
    // Non-fatal
  }
}

export async function getUserRevokedBeforeMs(userId: string): Promise<number | null> {
  if (!userId) return null;
  let result = localUserRevokedBefore.get(userId) ?? null;
  try {
    if (redis) {
      const raw = await redis.get(`${REVOKED_ALL_BEFORE_PREFIX}${userId}`);
      if (raw) {
        const parsed = Number(raw);
        if (Number.isFinite(parsed) && (result === null || parsed > result)) {
          localUserRevokedBefore.set(userId, parsed);
          result = parsed;
        }
      }
    }
  } catch {
    // Non-fatal
  }
  return result;
}

/**
 * Checks whether a user's JWT session is still active (not individually revoked,
 * not superseded by a sign-out-everywhere action, and not expired in DB).
 */
export async function isUserSessionActive(input: {
  userId: string;
  sessionId?: string | null;
  issuedAt?: number | null;
  nowMs?: number;
  db?: typeof prisma;
}): Promise<boolean> {
  const { userId, sessionId, issuedAt } = input;
  if (!userId) return false;

  const nowMs = input.nowMs ?? Date.now();
  const db = input.db ?? prisma;

  if (sessionId && (await isSessionIdRevokedInCache(sessionId))) {
    return false;
  }

  const revokedBeforeMs = await getUserRevokedBeforeMs(userId);
  if (revokedBeforeMs !== null) {
    if (typeof issuedAt !== "number" || issuedAt <= revokedBeforeMs) {
      return false;
    }
  }

  if (sessionId && typeof (db as any)?.session?.findUnique === "function") {
    try {
      const record = await (db as any).session.findUnique({
        where: { sessionToken: sessionId },
        select: { userId: true, revokedAt: true, expires: true },
      });

      if (record) {
        const expired =
          record.expires instanceof Date
            ? record.expires.getTime() <= nowMs
            : new Date(record.expires).getTime() <= nowMs;
        if (record.userId !== userId || record.revokedAt != null || expired) {
          await markSessionIdRevoked(sessionId);
          return false;
        }
      }
    } catch {
      // Preserve session on transient DB read failure unless explicitly revoked in cache
    }
  }

  return true;
}

/**
 * Throttled last-seen update for an active tracked session.
 */
export async function touchUserSession(input: {
  sessionId: string;
  userId: string;
  headers?: Headers | { get: (name: string) => string | null } | null;
  nowMs?: number;
  db?: typeof prisma;
}): Promise<void> {
  if (!input.sessionId || !input.userId) return;
  const db = input.db ?? prisma;
  if (typeof (db as any)?.session?.updateMany !== "function") return;

  const meta = extractSessionRequestMetadata(input.headers);
  const now = new Date(input.nowMs ?? Date.now());

  try {
    await (db as any).session.updateMany({
      where: {
        sessionToken: input.sessionId,
        userId: input.userId,
        revokedAt: null,
      },
      data: {
        lastSeenAt: now,
        ...(meta.userAgent !== "Unknown device" ? { userAgent: meta.userAgent } : {}),
        ...(meta.ipPrefix ? { ipPrefix: meta.ipPrefix } : {}),
      },
    });
  } catch {
    // Best-effort heartbeat
  }
}

/**
 * Lists active (non-revoked, non-expired) sessions for a user, marking the current session.
 */
export async function listUserSessions(
  userId: string,
  options: { currentSessionId?: string | null; nowMs?: number; db?: typeof prisma } = {},
): Promise<ActiveSessionView[]> {
  if (!userId) return [];
  const db = options.db ?? prisma;
  const now = new Date(options.nowMs ?? Date.now());
  if (typeof (db as any)?.session?.findMany !== "function") return [];

  const rows = (await (db as any).session.findMany({
    where: {
      userId,
      revokedAt: null,
      expires: { gt: now },
    },
    orderBy: [{ lastSeenAt: "desc" }, { createdAt: "desc" }],
    select: {
      sessionToken: true,
      userAgent: true,
      ipPrefix: true,
      createdAt: true,
      lastSeenAt: true,
      expires: true,
    },
  })) as Array<{
    sessionToken: string;
    userAgent: string | null;
    ipPrefix: string | null;
    createdAt: Date | string;
    lastSeenAt: Date | string;
    expires: Date | string;
  }>;

  return rows.map((row) => ({
    id: row.sessionToken,
    userAgent: row.userAgent || "Unknown device",
    ipPrefix: row.ipPrefix ? (maskIpPrefix(row.ipPrefix) ?? row.ipPrefix) : null,
    createdAt: row.createdAt,
    lastSeenAt: row.lastSeenAt,
    expires: row.expires,
    isCurrent: Boolean(options.currentSessionId && row.sessionToken === options.currentSessionId),
  }));
}

/**
 * Revokes a single session owned by `userId` so its next request fails authentication.
 */
export async function revokeUserSession(
  userId: string,
  sessionId: string,
  options: { currentSessionId?: string | null; nowMs?: number; db?: typeof prisma } = {},
): Promise<{ revoked: boolean; revokedCurrent: boolean }> {
  if (!userId || !sessionId) {
    return { revoked: false, revokedCurrent: false };
  }

  const db = options.db ?? prisma;
  const now = new Date(options.nowMs ?? Date.now());
  let updatedCount = 0;

  if (typeof (db as any)?.session?.updateMany === "function") {
    const result = await (db as any).session.updateMany({
      where: {
        sessionToken: sessionId,
        userId,
        revokedAt: null,
      },
      data: {
        revokedAt: now,
      },
    });
    updatedCount = Number(result?.count ?? 0);
  }

  if (updatedCount > 0) {
    await markSessionIdRevoked(sessionId);
    return {
      revoked: true,
      revokedCurrent: Boolean(options.currentSessionId && options.currentSessionId === sessionId),
    };
  }

  return { revoked: false, revokedCurrent: false };
}

/**
 * Revokes all active sessions for `userId` ("Sign out everywhere"), optionally excluding
 * one session. Invalidates all existing JWTs issued at or before this moment.
 */
export async function revokeAllUserSessions(
  userId: string,
  options: { exceptSessionId?: string | null; nowMs?: number; db?: typeof prisma } = {},
): Promise<{ revokedCount: number; revokedCurrent: boolean }> {
  if (!userId) {
    return { revokedCount: 0, revokedCurrent: false };
  }

  const db = options.db ?? prisma;
  const nowMs = options.nowMs ?? Date.now();
  const now = new Date(nowMs);
  let activeIds: string[] = [];

  if (typeof (db as any)?.session?.findMany === "function") {
    const rows = (await (db as any).session.findMany({
      where: {
        userId,
        revokedAt: null,
        ...(options.exceptSessionId ? { sessionToken: { not: options.exceptSessionId } } : {}),
      },
      select: { sessionToken: true },
    })) as Array<{ sessionToken: string }>;
    activeIds = rows.map((r) => r.sessionToken).filter(Boolean);
  }

  let revokedCount = 0;
  if (typeof (db as any)?.session?.updateMany === "function") {
    const res = await (db as any).session.updateMany({
      where: {
        userId,
        revokedAt: null,
        ...(options.exceptSessionId ? { sessionToken: { not: options.exceptSessionId } } : {}),
      },
      data: {
        revokedAt: now,
      },
    });
    revokedCount = Number(res?.count ?? activeIds.length);
  }

  await Promise.all(activeIds.map((id) => markSessionIdRevoked(id)));

  if (!options.exceptSessionId) {
    await markAllUserTokensRevokedBefore(userId, nowMs);
  }

  return {
    revokedCount,
    revokedCurrent: !options.exceptSessionId,
  };
}
