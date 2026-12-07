import { redis } from "@/lib/redis";
import { createLogger } from "@/lib/logger";

const log = createLogger({ context: { component: "webhook-secret-store" } });

/**
 * Default grace period for a previous webhook secret: 24 hours in seconds (86,400s).
 * Matches GitHub's maximum retry window for webhooks.
 */
export const DEFAULT_WEBHOOK_SECRET_GRACE_PERIOD_SECONDS = 86_400;

export const WEBHOOK_SECRET_CURRENT_KEY = "webhook:github:current_secret";
export const WEBHOOK_SECRET_PREVIOUS_KEY = "webhook:github:previous_secret";

export type RedisLike = {
  get: (key: string) => Promise<string | null>;
  set: (...args: unknown[]) => Promise<unknown>;
  del?: (...args: string[]) => Promise<unknown>;
};

// In-memory fallback if Redis is not configured
let inMemoryCurrentSecret: string | null = null;
let inMemoryPreviousSecret: { secret: string; expiresAt: number } | null = null;

export interface ResolvedWebhookSecrets {
  current: string;
  previous: string | null;
}

export interface ResolvedWebhookSecretCandidates extends ResolvedWebhookSecrets {
  previousSecrets: string[];
}

/**
 * Parses a single-env webhook secret configuration (`GITHUB_WEBHOOK_SECRET` or
 * `GITHUB_WEBHOOK_SECRET_FILE`) into an ordered, deduplicated list of secrets.
 * Supports comma-separated values (`new_sec,old_sec`) and newline-separated
 * entries (`new_sec\nold_sec`).
 */
export function parseWebhookSecretList(configuredSecret?: string | null): string[] {
  const secretStr = configuredSecret?.trim() ?? "";
  if (!secretStr) return [];

  const rawParts =
    secretStr.includes(",") || /[\r\n]/.test(secretStr) ? secretStr.split(/[,\r\n]+/) : [secretStr];

  const seen = new Set<string>();
  const secrets: string[] = [];
  for (const part of rawParts) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    secrets.push(trimmed);
  }
  return secrets;
}

/**
 * Resolves current and fallback webhook secrets without adding extra env vars:
 * 1. Multi-secret pinning in `GITHUB_WEBHOOK_SECRET` / `GITHUB_WEBHOOK_SECRET_FILE`
 *    via comma-separated or newline-separated values (e.g. `"new_sec,old_sec"`).
 * 2. Automatic Redis (or in-memory fallback) rotation detection with a 24h grace-period TTL.
 */
export async function resolveWebhookSecretCandidates(
  configuredSecret?: string | null,
  client?: RedisLike | null,
  gracePeriodSeconds: number = DEFAULT_WEBHOOK_SECRET_GRACE_PERIOD_SECONDS,
): Promise<ResolvedWebhookSecretCandidates> {
  const secretList = parseWebhookSecretList(configuredSecret);
  if (secretList.length === 0) {
    return { current: "", previous: null, previousSecrets: [] };
  }

  const redisClient = client !== undefined ? client : redis;

  // 1. Multi-secret ring configured directly in GITHUB_WEBHOOK_SECRET / *_FILE
  if (secretList.length > 1) {
    const [current, ...previousSecrets] = secretList;
    if (
      redisClient &&
      typeof redisClient.get === "function" &&
      typeof redisClient.set === "function"
    ) {
      try {
        const recordedCurrent = await redisClient.get(WEBHOOK_SECRET_CURRENT_KEY);
        if (recordedCurrent !== current) {
          await redisClient.set(
            WEBHOOK_SECRET_PREVIOUS_KEY,
            previousSecrets[0],
            "EX",
            gracePeriodSeconds,
          );
          await redisClient.set(WEBHOOK_SECRET_CURRENT_KEY, current);
        }
      } catch (err) {
        log.warn(
          "[WEBHOOK_SECRET_STORE] Redis error syncing multi-secret rotation ring; continuing with configured secrets",
          { error: err },
        );
      }
    }
    inMemoryCurrentSecret = current;
    inMemoryPreviousSecret = {
      secret: previousSecrets[0],
      expiresAt: Date.now() + gracePeriodSeconds * 1000,
    };
    return {
      current,
      previous: previousSecrets[0] ?? null,
      previousSecrets,
    };
  }

  const secretStr = secretList[0];

  // 2. Redis-backed grace period store
  if (
    redisClient &&
    typeof redisClient.get === "function" &&
    typeof redisClient.set === "function"
  ) {
    try {
      const recordedCurrent = await redisClient.get(WEBHOOK_SECRET_CURRENT_KEY);

      if (!recordedCurrent) {
        // First run or initial secret setup
        await redisClient.set(WEBHOOK_SECRET_CURRENT_KEY, secretStr);
        const previous = await redisClient.get(WEBHOOK_SECRET_PREVIOUS_KEY);
        return {
          current: secretStr,
          previous: previous ?? null,
          previousSecrets: previous ? [previous] : [],
        };
      }

      if (recordedCurrent !== secretStr) {
        // Rotation detected! Move old secret to previous with grace period TTL
        await redisClient.set(
          WEBHOOK_SECRET_PREVIOUS_KEY,
          recordedCurrent,
          "EX",
          gracePeriodSeconds,
        );
        await redisClient.set(WEBHOOK_SECRET_CURRENT_KEY, secretStr);
        log.info(
          "[WEBHOOK_SECRET_STORE] Webhook secret rotation detected; previous secret cached for grace period",
          { gracePeriodSeconds },
        );
        return {
          current: secretStr,
          previous: recordedCurrent,
          previousSecrets: [recordedCurrent],
        };
      }

      // No rotation; retrieve active previous secret if within grace period
      const previous = await redisClient.get(WEBHOOK_SECRET_PREVIOUS_KEY);
      return {
        current: secretStr,
        previous: previous ?? null,
        previousSecrets: previous ? [previous] : [],
      };
    } catch (err) {
      log.warn(
        "[WEBHOOK_SECRET_STORE] Redis error resolving webhook secrets; falling back to memory store",
        { error: err },
      );
    }
  }

  // 3. In-memory fallback
  const now = Date.now();
  if (!inMemoryCurrentSecret) {
    inMemoryCurrentSecret = secretStr;
    const prev =
      inMemoryPreviousSecret && inMemoryPreviousSecret.expiresAt > now
        ? inMemoryPreviousSecret.secret
        : null;
    return { current: secretStr, previous: prev, previousSecrets: prev ? [prev] : [] };
  }

  if (inMemoryCurrentSecret !== secretStr) {
    inMemoryPreviousSecret = {
      secret: inMemoryCurrentSecret,
      expiresAt: now + gracePeriodSeconds * 1000,
    };
    inMemoryCurrentSecret = secretStr;
    log.info(
      "[WEBHOOK_SECRET_STORE] In-memory secret rotation detected; previous secret cached for grace period",
      { gracePeriodSeconds },
    );
    return {
      current: secretStr,
      previous: inMemoryPreviousSecret.secret,
      previousSecrets: [inMemoryPreviousSecret.secret],
    };
  }

  const prev =
    inMemoryPreviousSecret && inMemoryPreviousSecret.expiresAt > now
      ? inMemoryPreviousSecret.secret
      : null;

  return { current: secretStr, previous: prev, previousSecrets: prev ? [prev] : [] };
}

/**
 * Resolves current and previous webhook secrets (`{ current, previous }`) without
 * maintaining a separate previous-secret environment variable.
 */
export async function resolveWebhookSecrets(
  configuredSecret?: string | null,
  client?: RedisLike | null,
  gracePeriodSeconds: number = DEFAULT_WEBHOOK_SECRET_GRACE_PERIOD_SECONDS,
): Promise<ResolvedWebhookSecrets> {
  const { current, previous } = await resolveWebhookSecretCandidates(
    configuredSecret,
    client,
    gracePeriodSeconds,
  );
  return { current, previous };
}

/**
 * Programmatically records a secret rotation with a grace period.
 */
export async function recordWebhookSecretRotation(
  newSecret: string,
  oldSecret: string,
  client?: RedisLike | null,
  gracePeriodSeconds: number = DEFAULT_WEBHOOK_SECRET_GRACE_PERIOD_SECONDS,
): Promise<void> {
  const redisClient = client !== undefined ? client : redis;
  if (redisClient && typeof redisClient.set === "function") {
    try {
      await redisClient.set(WEBHOOK_SECRET_PREVIOUS_KEY, oldSecret, "EX", gracePeriodSeconds);
      await redisClient.set(WEBHOOK_SECRET_CURRENT_KEY, newSecret);
    } catch (err) {
      log.warn("[WEBHOOK_SECRET_STORE] Failed to record secret rotation in Redis", { error: err });
    }
  }

  inMemoryCurrentSecret = newSecret;
  inMemoryPreviousSecret = {
    secret: oldSecret,
    expiresAt: Date.now() + gracePeriodSeconds * 1000,
  };
}

/**
 * Resets the in-memory store (used for unit testing).
 */
export function resetInMemoryWebhookSecretStore(): void {
  inMemoryCurrentSecret = null;
  inMemoryPreviousSecret = null;
}
