import { getRedisClient } from "@/lib/redis";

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
    const redis = getRedisClient();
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
    const redis = getRedisClient();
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
