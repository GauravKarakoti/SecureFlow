import { redis } from "@/lib/redis";
import { createLogger } from "@/lib/logger";

const log = createLogger({ context: { component: "webhook-dedup" } });

/**
 * 24 hours in seconds (86,400s).
 * Delivery IDs are kept in Redis for 24 hours to deduplicate webhook replays.
 */
export const WEBHOOK_DELIVERY_TTL_SECONDS = 86_400;

export const WEBHOOK_DELIVERY_KEY_PREFIX = "webhook:delivery:";

export type RedisClientLike = {
  set: (...args: unknown[]) => Promise<unknown>;
  del?: (...args: unknown[]) => Promise<unknown>;
  get?: (...args: unknown[]) => Promise<unknown>;
  exists?: (...args: unknown[]) => Promise<unknown>;
  mget?: (...args: unknown[]) => Promise<unknown[]>;
  incr?: (...args: unknown[]) => Promise<number>;
  expire?: (...args: unknown[]) => Promise<unknown>;
};

export interface WebhookEventStoreLike {
  create?: (args: { data: { deliveryId: string; processedAt?: Date | null } }) => Promise<unknown>;
  findMany?: (args: {
    where: { deliveryId: { in: string[] } };
    select?: { deliveryId: true; processedAt?: true };
  }) => Promise<Array<{ deliveryId: string; processedAt?: Date | null }>>;
  deleteMany?: (args: { where: Record<string, unknown> }) => Promise<unknown>;
}

export interface PersistentDedupeResult {
  isDuplicate: boolean;
  recorded: boolean;
  source: "redis" | "database" | "redis+database" | "none";
}

function isUniqueConstraintError(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  const code = (error as { code?: unknown }).code;
  if (code === "P2002") return true;
  const msg = (error as { message?: unknown }).message;
  return typeof msg === "string" && /unique constraint/i.test(msg);
}

export interface DedupeResult {
  isDuplicate: boolean;
  recorded: boolean;
}

/**
 * Derives the Redis key used to track webhook delivery IDs.
 */
export function webhookDeliveryKey(deliveryId: string): string {
  return `${WEBHOOK_DELIVERY_KEY_PREFIX}${deliveryId}`;
}

/**
 * Attempts to record a webhook delivery ID in Redis with a 24-hour TTL using
 * an atomic set-if-absent command (`SET key 1 EX 86400 NX`).
 *
 * Returns:
 * - `{ isDuplicate: true, recorded: false }` if the delivery was already recorded
 * - `{ isDuplicate: false, recorded: true }` if this is a new delivery
 * - `{ isDuplicate: false, recorded: false }` if Redis is unavailable (fail-open)
 */
export async function recordWebhookDelivery(
  deliveryId: string,
  client?: RedisClientLike | null,
): Promise<DedupeResult> {
  if (!deliveryId || typeof deliveryId !== "string" || !deliveryId.trim()) {
    return { isDuplicate: false, recorded: false };
  }

  const redisClient = client !== undefined ? client : redis;
  if (!redisClient || typeof redisClient.set !== "function") {
    return { isDuplicate: false, recorded: false };
  }

  const key = webhookDeliveryKey(deliveryId.trim());

  try {
    const result = await redisClient.set(key, "1", "EX", WEBHOOK_DELIVERY_TTL_SECONDS, "NX");

    // In Redis, SET ... NX returns "OK" when set, or null if key already existed
    const isNew = result === "OK" || result === true;
    return {
      isDuplicate: !isNew,
      recorded: isNew,
    };
  } catch (error) {
    // Structured logger (migration #563): honors LOG_LEVEL, sanitizes CR/LF in
    // the delivery id, and scrubs credentials on the attached error.
    log.warn("[WEBHOOK_DEDUPE] Redis error checking delivery; processing normally.", {
      deliveryId,
      error,
    });
    return { isDuplicate: false, recorded: false };
  }
}

/**
 * Check whether a webhook delivery is a duplicate.
 * Returns true if duplicate, false if new or if Redis is unavailable.
 */
export async function isDuplicateDelivery(
  deliveryId: string,
  client?: RedisClientLike | null,
): Promise<boolean> {
  const res = await recordWebhookDelivery(deliveryId, client);
  return res.isDuplicate;
}

/**
 * Claims a webhook delivery using both Redis (fast atomic NX lock) and Postgres
 * `WebhookEvent` unique constraint on `deliveryId` (#2354).
 *
 * Inserts `{ deliveryId, processedAt: null }` as an in-flight claim so duplicate
 * arrivals are caught by the unique constraint (`P2002`) even when Redis is
 * unavailable or flushed, while leaving `processedAt` null until completion.
 */
export async function claimPersistentWebhookDelivery(
  deliveryId: string,
  deps: {
    redisClient?: RedisClientLike | null;
    db?: { webhookEvent?: WebhookEventStoreLike } | null;
  } = {},
): Promise<PersistentDedupeResult> {
  if (!deliveryId || typeof deliveryId !== "string" || !deliveryId.trim()) {
    return { isDuplicate: false, recorded: false, source: "none" };
  }

  const trimmed = deliveryId.trim();
  const redisResult = await recordWebhookDelivery(trimmed, deps.redisClient);
  if (redisResult.isDuplicate) {
    return { isDuplicate: true, recorded: false, source: "redis" };
  }

  const webhookEventStore = deps.db?.webhookEvent;
  if (webhookEventStore && typeof webhookEventStore.create === "function") {
    try {
      await webhookEventStore.create({
        data: { deliveryId: trimmed, processedAt: null },
      });
      return {
        isDuplicate: false,
        recorded: true,
        source: redisResult.recorded ? "redis+database" : "database",
      };
    } catch (error) {
      if (isUniqueConstraintError(error)) {
        return { isDuplicate: true, recorded: false, source: "database" };
      }
      log.warn("[WEBHOOK_DEDUPE] Database claim failed; continuing with Redis claim.", {
        deliveryId: trimmed,
        error,
      });
    }
  }

  return {
    isDuplicate: false,
    recorded: redisResult.recorded,
    source: redisResult.recorded ? "redis" : "none",
  };
}

/**
 * Releases an in-flight delivery claim when queuing or mid-scan execution fails,
 * ensuring a legitimate retry or GitHub redelivery with the same delivery ID
 * is not blocked (#2354). Never deletes rows that already completed (`processedAt != null`).
 */
export async function releaseWebhookDelivery(
  deliveryId: string,
  deps: {
    redisClient?: RedisClientLike | null;
    db?: { webhookEvent?: WebhookEventStoreLike } | null;
  } = {},
): Promise<void> {
  if (!deliveryId || typeof deliveryId !== "string" || !deliveryId.trim()) {
    return;
  }

  const trimmed = deliveryId.trim();
  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;
  if (redisClient && typeof redisClient.del === "function") {
    try {
      await redisClient.del(webhookDeliveryKey(trimmed));
    } catch (error) {
      log.warn("[WEBHOOK_DEDUPE] Failed to release Redis delivery key:", {
        deliveryId: trimmed,
        error,
      });
    }
  }

  const webhookEventStore = deps.db?.webhookEvent;
  if (webhookEventStore && typeof webhookEventStore.deleteMany === "function") {
    try {
      await webhookEventStore.deleteMany({
        where: { deliveryId: trimmed, processedAt: null },
      });
    } catch (error) {
      log.warn("[WEBHOOK_DEDUPE] Failed to release database delivery claim:", {
        deliveryId: trimmed,
        error,
      });
    }
  }
}

/**
 * Checks which delivery IDs from a batch already exist in the persistent
 * `WebhookEvent` deduplication table or active Redis `webhook:delivery:<id>` keys.
 *
 * Used by the scheduled GitHub delivery recovery job (#3206) so already
 * processed or in-flight deliveries are never requested for redelivery.
 */
export async function findProcessedWebhookDeliveryIds(
  deliveryIds: readonly string[],
  deps: {
    redisClient?: RedisClientLike | null;
    db?: { webhookEvent?: WebhookEventStoreLike } | null;
  } = {},
): Promise<Set<string>> {
  const uniqueIds = Array.from(
    new Set(
      deliveryIds
        .map((id) => (typeof id === "string" ? id.trim() : ""))
        .filter((id) => id.length > 0),
    ),
  );
  const found = new Set<string>();
  if (uniqueIds.length === 0) {
    return found;
  }

  const webhookEventStore = deps.db?.webhookEvent;
  if (webhookEventStore && typeof webhookEventStore.findMany === "function") {
    try {
      const rows = await webhookEventStore.findMany({
        where: { deliveryId: { in: uniqueIds } },
        select: { deliveryId: true, processedAt: true },
      });
      if (Array.isArray(rows)) {
        for (const row of rows) {
          if (row?.deliveryId) {
            found.add(row.deliveryId);
          }
        }
      }
    } catch (error) {
      log.warn("[WEBHOOK_DEDUPE] Failed to query processed deliveries from database.", {
        count: uniqueIds.length,
        error,
      });
    }
  }

  const remaining = uniqueIds.filter((id) => !found.has(id));
  const redisClient = deps.redisClient !== undefined ? deps.redisClient : redis;
  if (remaining.length > 0 && redisClient) {
    const keys = remaining.map((id) => webhookDeliveryKey(id));
    try {
      if (typeof redisClient.mget === "function") {
        const values = await redisClient.mget(...keys);
        if (Array.isArray(values)) {
          values.forEach((val, idx) => {
            if (val !== null && val !== undefined) {
              found.add(remaining[idx]);
            }
          });
        }
      } else if (typeof redisClient.get === "function") {
        await Promise.all(
          remaining.map(async (id, idx) => {
            const val = await redisClient.get!(keys[idx]);
            if (val !== null && val !== undefined) {
              found.add(id);
            }
          }),
        );
      } else if (typeof redisClient.exists === "function") {
        await Promise.all(
          remaining.map(async (id, idx) => {
            const count = await redisClient.exists!(keys[idx]);
            if (Number(count) > 0) {
              found.add(id);
            }
          }),
        );
      }
    } catch (error) {
      log.warn("[WEBHOOK_DEDUPE] Failed to check processed deliveries in Redis.", {
        count: remaining.length,
        error,
      });
    }
  }

  return found;
}
