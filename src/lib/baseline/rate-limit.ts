import { redis } from "@/lib/redis";

export const DEFAULT_BASELINE_RERUN_COOLDOWN_MS = 5 * 60 * 1000; // 5 minutes
export const DEFAULT_BASELINE_RERUN_MAX_PER_HOUR = 6;
const HOUR_MS = 60 * 60 * 1000;

export interface BaselineRerunRateLimitResult {
  allowed: boolean;
  retryAfterSeconds?: number;
  remainingInHour?: number;
  reason?: string;
}

export interface BaselineRerunRateLimitOptions {
  cooldownMs?: number;
  maxPerHour?: number;
  now?: () => number;
  redisClient?: {
    set?: (...args: any[]) => Promise<any>;
    incr?: (key: string) => Promise<number>;
    pexpire?: (key: string, ms: number) => Promise<number>;
    pttl?: (key: string) => Promise<number>;
  } | null;
}

interface MemoryBucket {
  cooldownUntil: number;
  hourlyTimestamps: number[];
}

const memoryBuckets = new Map<string, MemoryBucket>();

export function resolveBaselineRerunCooldownMs(overrideMs?: number): number {
  if (typeof overrideMs === "number" && Number.isFinite(overrideMs) && overrideMs > 0) {
    return overrideMs;
  }
  const envMs = Number(process.env.BASELINE_RERUN_COOLDOWN_MS);
  if (Number.isFinite(envMs) && envMs > 0) {
    return envMs;
  }
  return DEFAULT_BASELINE_RERUN_COOLDOWN_MS;
}

export function resolveBaselineRerunMaxPerHour(overrideMax?: number): number {
  if (typeof overrideMax === "number" && Number.isFinite(overrideMax) && overrideMax > 0) {
    return Math.trunc(overrideMax);
  }
  const envMax = Number(process.env.BASELINE_RERUN_MAX_PER_HOUR);
  if (Number.isFinite(envMax) && envMax > 0) {
    return Math.trunc(envMax);
  }
  return DEFAULT_BASELINE_RERUN_MAX_PER_HOUR;
}

export function resetBaselineRerunRateLimitForTest(): void {
  memoryBuckets.clear();
}

/**
 * Enforces a per-repository cooldown and hourly cap for manual baseline re-runs (#2404).
 */
export async function checkAndConsumeBaselineRerunRateLimit(
  repositoryId: string,
  options: BaselineRerunRateLimitOptions = {},
): Promise<BaselineRerunRateLimitResult> {
  const nowMs = (options.now ?? Date.now)();
  const cooldownMs = resolveBaselineRerunCooldownMs(options.cooldownMs);
  const maxPerHour = resolveBaselineRerunMaxPerHour(options.maxPerHour);
  const client = options.redisClient !== undefined ? options.redisClient : (redis as any);

  if (client && typeof client.set === "function" && typeof client.incr === "function") {
    try {
      const cooldownKey = `baseline:rerun:cooldown:${repositoryId}`;
      const locked = await client.set(cooldownKey, String(nowMs), "PX", cooldownMs, "NX");
      if (!locked) {
        const ttlMs =
          typeof client.pttl === "function" ? await client.pttl(cooldownKey) : cooldownMs;
        const retryAfterSeconds = Math.max(1, Math.ceil((ttlMs > 0 ? ttlMs : cooldownMs) / 1000));
        return {
          allowed: false,
          retryAfterSeconds,
          reason: `Baseline scan recently ran for this repository. Try again in ${retryAfterSeconds}s.`,
        };
      }

      const hourlyKey = `baseline:rerun:hourly:${repositoryId}`;
      const count = await client.incr(hourlyKey);
      if (count === 1 && typeof client.pexpire === "function") {
        await client.pexpire(hourlyKey, HOUR_MS);
      }
      if (count > maxPerHour) {
        const ttlMs = typeof client.pttl === "function" ? await client.pttl(hourlyKey) : HOUR_MS;
        const retryAfterSeconds = Math.max(1, Math.ceil((ttlMs > 0 ? ttlMs : HOUR_MS) / 1000));
        return {
          allowed: false,
          retryAfterSeconds,
          remainingInHour: 0,
          reason: `Hourly baseline re-run limit (${maxPerHour}) reached for this repository.`,
        };
      }

      return {
        allowed: true,
        remainingInHour: Math.max(0, maxPerHour - count),
      };
    } catch {
      // Fall back to in-memory limiter if Redis command fails
    }
  }

  const bucket = memoryBuckets.get(repositoryId) ?? {
    cooldownUntil: 0,
    hourlyTimestamps: [],
  };
  bucket.hourlyTimestamps = bucket.hourlyTimestamps.filter((ts) => nowMs - ts < HOUR_MS);

  if (bucket.cooldownUntil > nowMs) {
    const retryAfterSeconds = Math.max(1, Math.ceil((bucket.cooldownUntil - nowMs) / 1000));
    memoryBuckets.set(repositoryId, bucket);
    return {
      allowed: false,
      retryAfterSeconds,
      reason: `Baseline scan recently ran for this repository. Try again in ${retryAfterSeconds}s.`,
    };
  }

  if (bucket.hourlyTimestamps.length >= maxPerHour) {
    const oldestTs = bucket.hourlyTimestamps[0];
    const retryAfterSeconds = Math.max(1, Math.ceil((HOUR_MS - (nowMs - oldestTs)) / 1000));
    memoryBuckets.set(repositoryId, bucket);
    return {
      allowed: false,
      retryAfterSeconds,
      remainingInHour: 0,
      reason: `Hourly baseline re-run limit (${maxPerHour}) reached for this repository.`,
    };
  }

  bucket.cooldownUntil = nowMs + cooldownMs;
  bucket.hourlyTimestamps.push(nowMs);
  memoryBuckets.set(repositoryId, bucket);

  return {
    allowed: true,
    remainingInHour: Math.max(0, maxPerHour - bucket.hourlyTimestamps.length),
  };
}
