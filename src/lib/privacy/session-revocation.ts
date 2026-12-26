import { redis } from "@/lib/redis";
import {
  enforceConcurrentSessionCap,
  evaluateSessionAnomaly,
  type ActiveSessionRecord,
  type SessionFingerprint,
} from "./session-anomaly-guard";
import {
  generateCascadeRevocationReceipt,
  type CascadeRevocationReceipt,
} from "./session-anomaly-proof";

const REVOKED_USER_KEY_PREFIX = "secureflow:revoked-user:";
const REVOKED_USER_TTL_SECONDS = 365 * 24 * 60 * 60; // Matches 1-year JWT maxAge

const globalForRevocation = globalThis as typeof globalThis & {
  __secureflowRevokedUsers?: Set<string>;
};

const localRevokedUsers =
  globalForRevocation.__secureflowRevokedUsers ??
  (globalForRevocation.__secureflowRevokedUsers = new Set<string>());

/**
 * Marks a deleted user's sessions as immediately revoked across both local process memory
 * and Redis (when configured), ensuring stale JWT session cookies cannot be reused.
 */
export async function markUserSessionRevoked(userId: string): Promise<void> {
  if (!userId) return;
  localRevokedUsers.add(userId);
  try {
    if (redis) {
      await redis.set(`${REVOKED_USER_KEY_PREFIX}${userId}`, "1", "EX", REVOKED_USER_TTL_SECONDS);
    }
  } catch {
    // Non-fatal: PostgreSQL user existence check and local set still protect requests
  }
}

/**
 * Checks whether a user ID has been revoked via self-service deletion.
 */
export async function isUserSessionRevoked(userId: string): Promise<boolean> {
  if (!userId) return true;
  if (localRevokedUsers.has(userId)) {
    return true;
  }
  try {
    if (redis) {
      const value = await redis.get(`${REVOKED_USER_KEY_PREFIX}${userId}`);
      if (value === "1") {
        localRevokedUsers.add(userId);
        return true;
      }
    }
  } catch {
    // Non-fatal
  }
  return false;
}

/**
 * Test helper to clear in-memory revoked user cache between test cases.
 */
export function _clearRevokedUsersForTest(): void {
  localRevokedUsers.clear();
}

/**
 * Validates a session against revocation, device-fingerprint drift, and
 * concurrent-session caps (#2815).
 */
export async function validateSessionWithAnomalyGuard(input: {
  userId: string;
  baseline?: SessionFingerprint;
  current?: SessionFingerprint;
  activeSessions?: readonly ActiveSessionRecord[];
  maxConcurrentSessions?: number;
}): Promise<{
  allowed: boolean;
  reason: "REVOKED" | "ANOMALY_REVOKED" | null;
  evictedSessionIds: string[];
}> {
  if (await isUserSessionRevoked(input.userId)) {
    return { allowed: false, reason: "REVOKED", evictedSessionIds: [] };
  }

  if (input.baseline && input.current) {
    const anomaly = evaluateSessionAnomaly({
      baseline: input.baseline,
      current: input.current,
    });
    if (anomaly.anomalous) {
      await markUserSessionRevoked(input.userId);
      return { allowed: false, reason: "ANOMALY_REVOKED", evictedSessionIds: [] };
    }
  }

  const evictedSessionIds = input.activeSessions
    ? enforceConcurrentSessionCap(
        input.activeSessions,
        input.maxConcurrentSessions,
      ).evicted.map((s) => s.sessionId)
    : [];

  return { allowed: true, reason: null, evictedSessionIds };
}

export async function revokeUserSessionsWithProof(
  userId: string,
  sessionIds: readonly string[],
  revokedAtMs = Date.now(),
): Promise<CascadeRevocationReceipt> {
  await markUserSessionRevoked(userId);
  return generateCascadeRevocationReceipt(userId, sessionIds, revokedAtMs);
}
