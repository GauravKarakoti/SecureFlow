/**
 * Scheduled GitHub App Webhook Delivery Recovery (#3206)
 *
 * When SecureFlow is unreachable or returns 5xx during an outage, GitHub does not
 * automatically retry failed webhook deliveries. This service polls GitHub's
 * App-level deliveries API (`GET /app/hook/deliveries`) using App JWT auth,
 * identifies recoverable failures inside a configurable lookback window, skips any
 * delivery IDs already processed by existing deduplication (`WebhookEvent` + Redis),
 * enforces a per-delivery attempt ceiling and GitHub API rate-limit budget, and
 * requests redelivery (`POST /app/hook/deliveries/{delivery_id}/attempts`).
 */

import prisma from "@/lib/prisma";
import { redis } from "@/lib/redis";
import {
  createGitHubAppClient,
  WebhookConfigurationError,
  type GitHubAppClientOptions,
} from "@/lib/github/app-auth";
import { extractGitHubRetryAfterMs, isGitHubApiRateLimitError } from "@/lib/github/throttling";
import {
  findProcessedWebhookDeliveryIds,
  type RedisClientLike,
  type WebhookEventStoreLike,
} from "@/lib/github/webhook-dedup";
import { createLogger } from "@/lib/logger";

const log = createLogger({ context: { component: "webhook-delivery-recovery" } });

export const DEFAULT_WEBHOOK_RECOVERY_INTERVAL_MS = 300_000; // 5 minutes
export const MIN_WEBHOOK_RECOVERY_INTERVAL_MS = 10_000; // 10 seconds
export const DEFAULT_WEBHOOK_RECOVERY_WINDOW_MINUTES = 120; // 2 hours
export const MAX_WEBHOOK_RECOVERY_WINDOW_MINUTES = 4_320; // 3 days (GitHub retention limit)
export const DEFAULT_WEBHOOK_RECOVERY_MAX_ATTEMPTS = 3;
export const MAX_WEBHOOK_RECOVERY_MAX_ATTEMPTS = 10;
export const DEFAULT_WEBHOOK_RECOVERY_MAX_PER_RUN = 25;
export const DEFAULT_WEBHOOK_RECOVERY_MAX_PAGES = 10;
export const DEFAULT_WEBHOOK_RECOVERY_PER_PAGE = 100;
export const DEFAULT_WEBHOOK_RECOVERY_RATE_LIMIT_RESERVE = 50;
export const DEFAULT_WEBHOOK_RECOVERY_DELAY_BETWEEN_MS = 100;
export const WEBHOOK_RECOVERY_ATTEMPTS_KEY_PREFIX = "webhook:recovery:attempts:";
export const WEBHOOK_RECOVERY_ATTEMPTS_TTL_SECONDS = 259_200; // 72 hours
const WEBHOOK_RECOVERY_LOCK_KEY = "webhook:recovery:sweep-lock";
const WEBHOOK_RECOVERY_LOCK_TTL_MS = 120_000;

const DISABLED_WORDS = new Set(["0", "false", "no", "off", "disabled"]);

/** Client/permanent HTTP errors that should NOT be auto-redelivered. */
const NON_RECOVERABLE_CLIENT_STATUSES = new Set([400, 401, 403, 404, 405, 410, 413, 415, 422]);

/** Bounded in-memory attempt tracker used when Redis is unavailable. */
const MAX_MEMORY_ATTEMPT_ENTRIES = 10_000;
const memoryAttempts = new Map<string, { count: number; expiresAt: number }>();

let inProcessSweepActive = false;
let schedulerTimer: ReturnType<typeof setInterval> | null = null;

export interface GitHubHookDelivery {
  id: number | string;
  guid: string;
  delivered_at: string;
  redelivery?: boolean;
  duration?: number;
  status?: string | null;
  status_code?: number | null;
  event?: string | null;
  action?: string | null;
  installation_id?: number | null;
  repository_id?: number | null;
  throttled_at?: string | null;
}

export interface GitHubAppOctokitLike {
  request: (
    route: string,
    params?: Record<string, unknown>,
  ) => Promise<{
    status?: number;
    data: unknown;
    headers?: Record<string, unknown>;
  }>;
}

export interface GitHubAppClientLike {
  octokit: GitHubAppOctokitLike;
}

export interface WebhookDeliveryRecoveryConfig {
  enabled: boolean;
  intervalMs: number;
  windowMinutes: number;
  maxAttempts: number;
  maxRedeliveriesPerRun: number;
  maxPages: number;
  perPage: number;
  rateLimitReserve: number;
  delayBetweenRequestsMs: number;
}

export interface WebhookDeliveryRecoveryDbLike {
  webhookEvent?: WebhookEventStoreLike;
  auditLog?: {
    create?: (args: { data: Record<string, unknown> }) => Promise<unknown>;
  };
}

export interface WebhookDeliveryRecoveryOptions {
  trigger?: "scheduled" | "manual";
  triggeredByUserId?: string;
  force?: boolean;
  windowMinutes?: number;
  maxAttempts?: number;
  maxRedeliveriesPerRun?: number;
  maxPages?: number;
  perPage?: number;
  rateLimitReserve?: number;
  delayBetweenRequestsMs?: number;
  appClient?: GitHubAppClientLike;
  appClientOptions?: GitHubAppClientOptions;
  db?: WebhookDeliveryRecoveryDbLike | null;
  redisClient?: RedisClientLike | null;
  env?: Readonly<Record<string, string | undefined>>;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

export type WebhookDeliveryRecoveryStatus =
  "completed" | "skipped_disabled" | "skipped_unconfigured" | "skipped_locked" | "rate_limited";

export interface WebhookDeliveryRecoveryResult {
  status: WebhookDeliveryRecoveryStatus;
  trigger: "scheduled" | "manual";
  windowMinutes: number;
  maxAttempts: number;
  scannedDeliveries: number;
  failedInWindow: number;
  alreadySucceededSkipped: number;
  alreadyProcessedSkipped: number;
  maxAttemptsSkipped: number;
  rateLimitSkipped: number;
  redeliveredCount: number;
  redeliveryFailedCount: number;
  rateLimited: boolean;
  retryAfterMs?: number;
  remainingRateLimit?: number;
  redeliveredIds: string[];
  durationMs: number;
}

function parseBoundedInt(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const parsed = Number(raw.trim());
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}

export function isWebhookDeliveryRecoveryEnabled(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  const raw = env.WEBHOOK_RECOVERY_ENABLED;
  if (raw === undefined || raw.trim() === "") return true;
  return !DISABLED_WORDS.has(raw.trim().toLowerCase());
}

export function resolveWebhookRecoveryConfig(
  env: Readonly<Record<string, string | undefined>> = process.env,
): WebhookDeliveryRecoveryConfig {
  return {
    enabled: isWebhookDeliveryRecoveryEnabled(env),
    intervalMs: parseBoundedInt(
      env.WEBHOOK_RECOVERY_INTERVAL_MS,
      DEFAULT_WEBHOOK_RECOVERY_INTERVAL_MS,
      MIN_WEBHOOK_RECOVERY_INTERVAL_MS,
      86_400_000,
    ),
    windowMinutes: parseBoundedInt(
      env.WEBHOOK_RECOVERY_WINDOW_MINUTES,
      DEFAULT_WEBHOOK_RECOVERY_WINDOW_MINUTES,
      1,
      MAX_WEBHOOK_RECOVERY_WINDOW_MINUTES,
    ),
    maxAttempts: parseBoundedInt(
      env.WEBHOOK_RECOVERY_MAX_ATTEMPTS,
      DEFAULT_WEBHOOK_RECOVERY_MAX_ATTEMPTS,
      1,
      MAX_WEBHOOK_RECOVERY_MAX_ATTEMPTS,
    ),
    maxRedeliveriesPerRun: parseBoundedInt(
      env.WEBHOOK_RECOVERY_MAX_PER_RUN,
      DEFAULT_WEBHOOK_RECOVERY_MAX_PER_RUN,
      1,
      500,
    ),
    maxPages: DEFAULT_WEBHOOK_RECOVERY_MAX_PAGES,
    perPage: DEFAULT_WEBHOOK_RECOVERY_PER_PAGE,
    rateLimitReserve: DEFAULT_WEBHOOK_RECOVERY_RATE_LIMIT_RESERVE,
    delayBetweenRequestsMs: DEFAULT_WEBHOOK_RECOVERY_DELAY_BETWEEN_MS,
  };
}

/**
 * Extracts the `cursor` query parameter from a GitHub REST `Link` header's `rel="next"` URL.
 */
export function extractNextCursor(linkHeader?: string | null): string | undefined {
  if (!linkHeader || typeof linkHeader !== "string") return undefined;
  const parts = linkHeader.split(",");
  for (const part of parts) {
    if (!/;\s*rel=["']?next["']?/i.test(part)) continue;
    const match = part.match(/<([^>]+)>/);
    if (!match?.[1]) continue;
    try {
      const parsed = new URL(match[1], "https://api.github.com");
      const cursor = parsed.searchParams.get("cursor")?.trim();
      if (cursor) return cursor;
    } catch {
      const fallback = match[1].match(/[?&]cursor=([^&]+)/);
      if (fallback?.[1]) return decodeURIComponent(fallback[1]);
    }
  }
  return undefined;
}

/**
 * Reads the integer `x-ratelimit-remaining` header (case-insensitive) if present.
 */
export function parseRateLimitRemaining(headers?: Record<string, unknown>): number | undefined {
  if (!headers || typeof headers !== "object") return undefined;
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === "x-ratelimit-remaining" && v !== undefined && v !== null) {
      const n = Number(v);
      if (Number.isFinite(n) && n >= 0) return n;
    }
  }
  return undefined;
}

function isSucceededHookDelivery(delivery: GitHubHookDelivery): boolean {
  if (typeof delivery.status_code === "number") {
    return delivery.status_code >= 200 && delivery.status_code < 300;
  }
  return typeof delivery.status === "string" && delivery.status.trim().toUpperCase() === "OK";
}

/**
 * Identifies GitHub App webhook deliveries that failed due to an outage or
 * transient server error (`5xx`, timeout/network `0`, `408`, `429`) and should
 * be recovered automatically. Excludes `ping` events, successful 2xx responses,
 * and permanent 4xx rejections (such as bad signatures or invalid payloads).
 */
export function isRecoverableFailedHookDelivery(delivery: GitHubHookDelivery): boolean {
  if (!delivery || (!delivery.guid && delivery.id === undefined)) {
    return false;
  }

  const event = typeof delivery.event === "string" ? delivery.event.trim().toLowerCase() : "";
  if (event === "ping") {
    return false;
  }

  if (typeof delivery.status_code === "number") {
    if (delivery.status_code >= 200 && delivery.status_code < 300) {
      return false;
    }
    if (NON_RECOVERABLE_CLIENT_STATUSES.has(delivery.status_code)) {
      return false;
    }
    return (
      delivery.status_code === 0 ||
      delivery.status_code === 408 ||
      delivery.status_code === 429 ||
      delivery.status_code >= 500
    );
  }

  const statusText =
    typeof delivery.status === "string" ? delivery.status.trim().toUpperCase() : "";
  return Boolean(statusText) && statusText !== "OK";
}

function recoveryAttemptKey(deliveryGuid: string): string {
  return `${WEBHOOK_RECOVERY_ATTEMPTS_KEY_PREFIX}${deliveryGuid}`;
}

export function _resetRecoveryAttemptsForTest(): void {
  memoryAttempts.clear();
  inProcessSweepActive = false;
}

function getMemoryAttemptCount(key: string, nowMs: number): number {
  const existing = memoryAttempts.get(key);
  if (!existing) return 0;
  if (existing.expiresAt <= nowMs) {
    memoryAttempts.delete(key);
    return 0;
  }
  return existing.count;
}

function incrementMemoryAttemptCount(key: string, nowMs: number): number {
  const current = getMemoryAttemptCount(key, nowMs);
  if (!memoryAttempts.has(key) && memoryAttempts.size >= MAX_MEMORY_ATTEMPT_ENTRIES) {
    const oldestKey = memoryAttempts.keys().next().value;
    if (oldestKey) memoryAttempts.delete(oldestKey);
  }
  const next = current + 1;
  memoryAttempts.set(key, {
    count: next,
    expiresAt: nowMs + WEBHOOK_RECOVERY_ATTEMPTS_TTL_SECONDS * 1000,
  });
  return next;
}

async function getRecoveryAttemptCount(
  deliveryGuid: string,
  redisClient: RedisClientLike | null | undefined,
  nowMs: number,
): Promise<number> {
  const key = recoveryAttemptKey(deliveryGuid);
  if (redisClient && typeof redisClient.get === "function") {
    try {
      const raw = await redisClient.get(key);
      if (raw !== null && raw !== undefined) {
        const parsed = Number(raw);
        if (Number.isFinite(parsed) && parsed >= 0) return parsed;
      }
      return 0;
    } catch (error) {
      log.warn(
        "[WebhookDeliveryRecovery] Failed reading attempt counter from Redis; using memory fallback.",
        {
          error,
        },
      );
    }
  }
  return getMemoryAttemptCount(key, nowMs);
}

async function incrementRecoveryAttemptCount(
  deliveryGuid: string,
  redisClient: RedisClientLike | null | undefined,
  nowMs: number,
): Promise<number> {
  const key = recoveryAttemptKey(deliveryGuid);
  if (redisClient && typeof redisClient.incr === "function") {
    try {
      const next = await redisClient.incr(key);
      if (typeof redisClient.expire === "function") {
        await redisClient.expire(key, WEBHOOK_RECOVERY_ATTEMPTS_TTL_SECONDS);
      }
      return next;
    } catch (error) {
      log.warn(
        "[WebhookDeliveryRecovery] Failed incrementing attempt counter in Redis; using memory fallback.",
        {
          error,
        },
      );
    }
  }
  return incrementMemoryAttemptCount(key, nowMs);
}

async function acquireSweepLock(
  redisClient: RedisClientLike | null | undefined,
): Promise<{ acquired: boolean; release: () => Promise<void> }> {
  if (inProcessSweepActive) {
    return { acquired: false, release: async () => {} };
  }
  inProcessSweepActive = true;

  let redisLocked = false;
  if (redisClient && typeof redisClient.set === "function") {
    try {
      const token = `${process.pid}-${Date.now()}`;
      const res = await redisClient.set(
        WEBHOOK_RECOVERY_LOCK_KEY,
        token,
        "PX",
        WEBHOOK_RECOVERY_LOCK_TTL_MS,
        "NX",
      );
      if (res !== "OK" && res !== true) {
        inProcessSweepActive = false;
        return { acquired: false, release: async () => {} };
      }
      redisLocked = true;
    } catch (error) {
      log.warn("[WebhookDeliveryRecovery] Redis lock unavailable; continuing with local mutex.", {
        error,
      });
    }
  }

  return {
    acquired: true,
    release: async () => {
      inProcessSweepActive = false;
      if (redisLocked && redisClient && typeof redisClient.del === "function") {
        await redisClient.del(WEBHOOK_RECOVERY_LOCK_KEY).catch(() => {});
      }
    },
  };
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface DeliveryAggregation {
  canonicalKey: string;
  latestFailure: GitHubHookDelivery;
  priorRedeliveries: number;
}

/**
 * Lists recent GitHub App deliveries via App JWT auth (`GET /app/hook/deliveries`),
 * selects recoverable failed deliveries inside the lookback window whose GUID has
 * not succeeded subsequently and has not already been recorded in SecureFlow's
 * deduplication stores, and requests GitHub redelivery up to `maxAttempts` times.
 */
export async function recoverFailedWebhookDeliveries(
  options: WebhookDeliveryRecoveryOptions = {},
): Promise<WebhookDeliveryRecoveryResult> {
  const env = options.env ?? process.env;
  const nowFn = options.now ?? Date.now;
  const sleepFn = options.sleep ?? defaultSleep;
  const startedAt = nowFn();
  const trigger = options.trigger ?? "scheduled";
  const cfg = resolveWebhookRecoveryConfig(env);

  const windowMinutes =
    options.windowMinutes !== undefined
      ? Math.min(
          MAX_WEBHOOK_RECOVERY_WINDOW_MINUTES,
          Math.max(1, Math.floor(options.windowMinutes)),
        )
      : cfg.windowMinutes;
  const maxAttempts =
    options.maxAttempts !== undefined
      ? Math.min(MAX_WEBHOOK_RECOVERY_MAX_ATTEMPTS, Math.max(1, Math.floor(options.maxAttempts)))
      : cfg.maxAttempts;
  const maxRedeliveriesPerRun =
    options.maxRedeliveriesPerRun !== undefined
      ? Math.max(1, Math.floor(options.maxRedeliveriesPerRun))
      : cfg.maxRedeliveriesPerRun;
  const maxPages = options.maxPages ?? cfg.maxPages;
  const perPage = options.perPage ?? cfg.perPage;
  const rateLimitReserve = options.rateLimitReserve ?? cfg.rateLimitReserve;
  const delayBetweenRequestsMs = options.delayBetweenRequestsMs ?? cfg.delayBetweenRequestsMs;

  const baseResult = (status: WebhookDeliveryRecoveryStatus): WebhookDeliveryRecoveryResult => ({
    status,
    trigger,
    windowMinutes,
    maxAttempts,
    scannedDeliveries: 0,
    failedInWindow: 0,
    alreadySucceededSkipped: 0,
    alreadyProcessedSkipped: 0,
    maxAttemptsSkipped: 0,
    rateLimitSkipped: 0,
    redeliveredCount: 0,
    redeliveryFailedCount: 0,
    rateLimited: status === "rate_limited",
    redeliveredIds: [],
    durationMs: Math.max(0, nowFn() - startedAt),
  });

  if (!cfg.enabled && !options.force) {
    return baseResult("skipped_disabled");
  }

  const redisClient: RedisClientLike | null =
    options.redisClient !== undefined
      ? options.redisClient
      : (redis as unknown as RedisClientLike | null);
  const db: WebhookDeliveryRecoveryDbLike | null =
    options.db !== undefined ? options.db : (prisma as unknown as WebhookDeliveryRecoveryDbLike);

  const lock = await acquireSweepLock(redisClient);
  if (!lock.acquired) {
    log.info("[WebhookDeliveryRecovery] Skipping sweep; another recovery run is active.", {
      trigger,
    });
    return baseResult("skipped_locked");
  }

  const summary = baseResult("completed");

  try {
    let appClient = options.appClient;
    if (!appClient) {
      try {
        appClient = createGitHubAppClient(options.appClientOptions, env);
      } catch (error) {
        if (error instanceof WebhookConfigurationError) {
          log.info("[WebhookDeliveryRecovery] Skipping sweep; GitHub App credentials missing.", {
            trigger,
          });
          summary.status = "skipped_unconfigured";
          summary.durationMs = Math.max(0, nowFn() - startedAt);
          return summary;
        }
        throw error;
      }
    }

    const windowStartMs = nowFn() - windowMinutes * 60_000;
    const succeededGuids = new Set<string>();
    const redeliveryCounts = new Map<string, number>();
    const latestFailureByGuid = new Map<string, GitHubHookDelivery>();
    const failureGuidsAll = new Set<string>();

    let cursor: string | undefined;
    for (let page = 0; page < maxPages; page++) {
      let response: {
        status?: number;
        data: unknown;
        headers?: Record<string, unknown>;
      };

      try {
        response = await appClient.octokit.request("GET /app/hook/deliveries", {
          per_page: perPage,
          ...(cursor ? { cursor } : {}),
          headers: {
            "X-GitHub-Api-Version": "2022-11-28",
          },
        });
      } catch (err) {
        if (isGitHubApiRateLimitError(err)) {
          summary.rateLimited = true;
          summary.status = "rate_limited";
          summary.retryAfterMs = extractGitHubRetryAfterMs(err);
          log.warn(
            "[WebhookDeliveryRecovery] GitHub API rate limit hit while listing deliveries.",
            {
              trigger,
              retryAfterMs: summary.retryAfterMs,
              scannedDeliveries: summary.scannedDeliveries,
            },
          );
          summary.durationMs = Math.max(0, nowFn() - startedAt);
          return summary;
        }
        throw err;
      }

      const remaining = parseRateLimitRemaining(response.headers);
      if (remaining !== undefined) {
        summary.remainingRateLimit = remaining;
      }

      const pageItems = Array.isArray(response.data) ? (response.data as GitHubHookDelivery[]) : [];
      if (pageItems.length === 0) {
        break;
      }

      let sawOlderThanWindow = false;
      for (const delivery of pageItems) {
        const deliveredAtMs = Date.parse(delivery.delivered_at);
        if (Number.isFinite(deliveredAtMs) && deliveredAtMs < windowStartMs) {
          sawOlderThanWindow = true;
          continue;
        }

        summary.scannedDeliveries++;
        const canonicalKey = (delivery.guid || String(delivery.id)).trim();
        if (!canonicalKey) continue;

        if (delivery.redelivery) {
          redeliveryCounts.set(canonicalKey, (redeliveryCounts.get(canonicalKey) ?? 0) + 1);
        }

        if (isSucceededHookDelivery(delivery)) {
          succeededGuids.add(canonicalKey);
          continue;
        }

        if (isRecoverableFailedHookDelivery(delivery)) {
          failureGuidsAll.add(canonicalKey);
          if (!latestFailureByGuid.has(canonicalKey)) {
            latestFailureByGuid.set(canonicalKey, delivery);
          }
        }
      }

      if (sawOlderThanWindow) {
        break;
      }

      if (remaining !== undefined && remaining <= rateLimitReserve) {
        summary.rateLimited = true;
        summary.status = "rate_limited";
        break;
      }

      cursor = extractNextCursor(
        typeof response.headers?.link === "string"
          ? response.headers.link
          : typeof response.headers?.Link === "string"
            ? response.headers.Link
            : undefined,
      );
      if (!cursor) {
        break;
      }
    }

    // Remove GUIDs that already have a subsequent successful delivery in GitHub's history.
    const pendingRecoveries: DeliveryAggregation[] = [];
    for (const [guid, failure] of latestFailureByGuid.entries()) {
      if (succeededGuids.has(guid)) {
        summary.alreadySucceededSkipped++;
        continue;
      }
      pendingRecoveries.push({
        canonicalKey: guid,
        latestFailure: failure,
        priorRedeliveries: redeliveryCounts.get(guid) ?? 0,
      });
    }
    summary.failedInWindow = failureGuidsAll.size;

    // Cross-check existing deduplication (Postgres WebhookEvent + Redis webhook:delivery:<id>)
    const dedupCheckIds = pendingRecoveries.flatMap((entry) => [
      entry.canonicalKey,
      String(entry.latestFailure.id),
    ]);
    const processedSet = await findProcessedWebhookDeliveryIds(dedupCheckIds, {
      redisClient,
      db,
    });

    for (let i = 0; i < pendingRecoveries.length; i++) {
      const entry = pendingRecoveries[i];
      const numericId = String(entry.latestFailure.id);

      if (processedSet.has(entry.canonicalKey) || processedSet.has(numericId)) {
        summary.alreadyProcessedSkipped++;
        continue;
      }

      if (summary.redeliveredCount >= maxRedeliveriesPerRun) {
        summary.rateLimitSkipped += pendingRecoveries.length - i;
        break;
      }

      if (
        summary.remainingRateLimit !== undefined &&
        summary.remainingRateLimit <= rateLimitReserve
      ) {
        summary.rateLimited = true;
        summary.status = "rate_limited";
        summary.rateLimitSkipped += pendingRecoveries.length - i;
        break;
      }

      const storedAttempts = await getRecoveryAttemptCount(
        entry.canonicalKey,
        redisClient,
        nowFn(),
      );
      const effectiveAttempts = Math.max(storedAttempts, entry.priorRedeliveries);
      if (effectiveAttempts >= maxAttempts) {
        summary.maxAttemptsSkipped++;
        continue;
      }

      try {
        const redeliverRes = await appClient.octokit.request(
          "POST /app/hook/deliveries/{delivery_id}/attempts",
          {
            delivery_id: entry.latestFailure.id,
            headers: {
              "X-GitHub-Api-Version": "2022-11-28",
            },
          },
        );

        const nextRemaining = parseRateLimitRemaining(redeliverRes?.headers);
        if (nextRemaining !== undefined) {
          summary.remainingRateLimit = nextRemaining;
        }

        await incrementRecoveryAttemptCount(entry.canonicalKey, redisClient, nowFn());
        summary.redeliveredCount++;
        summary.redeliveredIds.push(entry.canonicalKey);

        if (delayBetweenRequestsMs > 0 && i < pendingRecoveries.length - 1) {
          await sleepFn(delayBetweenRequestsMs);
        }
      } catch (err) {
        if (isGitHubApiRateLimitError(err)) {
          summary.rateLimited = true;
          summary.status = "rate_limited";
          summary.retryAfterMs = extractGitHubRetryAfterMs(err);
          summary.rateLimitSkipped += pendingRecoveries.length - i;
          log.warn("[WebhookDeliveryRecovery] Rate limit hit while requesting redelivery.", {
            trigger,
            deliveryGuid: entry.canonicalKey,
            retryAfterMs: summary.retryAfterMs,
          });
          break;
        }

        summary.redeliveryFailedCount++;
        const errStatus = (err as { status?: number })?.status;
        log.warn("[WebhookDeliveryRecovery] Redelivery attempt failed for delivery.", {
          trigger,
          deliveryId: numericId,
          deliveryGuid: entry.canonicalKey,
          event: entry.latestFailure.event ?? undefined,
          status: errStatus,
        });
      }
    }

    summary.durationMs = Math.max(0, nowFn() - startedAt);

    log.info("[WebhookDeliveryRecovery] Sweep completed", {
      status: summary.status,
      trigger: summary.trigger,
      windowMinutes: summary.windowMinutes,
      maxAttempts: summary.maxAttempts,
      scannedDeliveries: summary.scannedDeliveries,
      failedInWindow: summary.failedInWindow,
      alreadySucceededSkipped: summary.alreadySucceededSkipped,
      alreadyProcessedSkipped: summary.alreadyProcessedSkipped,
      maxAttemptsSkipped: summary.maxAttemptsSkipped,
      rateLimitSkipped: summary.rateLimitSkipped,
      redeliveredCount: summary.redeliveredCount,
      redeliveryFailedCount: summary.redeliveryFailedCount,
      rateLimited: summary.rateLimited,
      durationMs: summary.durationMs,
    });

    if ((trigger === "manual" || summary.redeliveredCount > 0) && db?.auditLog?.create) {
      await db.auditLog
        .create({
          data: {
            userId: options.triggeredByUserId || null,
            action: "WEBHOOK_DELIVERY_RECOVERY",
            resource: "github_app_hook_deliveries",
            decision: summary.rateLimited ? "RATE_LIMITED" : "COMPLETED",
            metadata: {
              trigger: summary.trigger,
              windowMinutes: summary.windowMinutes,
              maxAttempts: summary.maxAttempts,
              scannedDeliveries: summary.scannedDeliveries,
              failedInWindow: summary.failedInWindow,
              redeliveredCount: summary.redeliveredCount,
              alreadyProcessedSkipped: summary.alreadyProcessedSkipped,
              maxAttemptsSkipped: summary.maxAttemptsSkipped,
              redeliveryFailedCount: summary.redeliveryFailedCount,
              rateLimited: summary.rateLimited,
            },
          },
        })
        .catch(() => {});
    }

    return summary;
  } finally {
    await lock.release();
  }
}

/**
 * Starts the periodic background webhook delivery recovery scheduler.
 * Safe to invoke multiple times; returns a stop handle.
 */
export function startWebhookDeliveryRecoveryScheduler(
  options: WebhookDeliveryRecoveryOptions & { intervalMs?: number; runOnStart?: boolean } = {},
): () => void {
  if (schedulerTimer) {
    return stopWebhookDeliveryRecoveryScheduler;
  }

  const cfg = resolveWebhookRecoveryConfig(options.env);
  if (!cfg.enabled && !options.force) {
    return stopWebhookDeliveryRecoveryScheduler;
  }

  const intervalMs = options.intervalMs ?? cfg.intervalMs;

  if (options.runOnStart !== false) {
    void recoverFailedWebhookDeliveries({ ...options, trigger: "scheduled" }).catch((err) => {
      log.error("[WebhookDeliveryRecovery] Initial scheduled sweep failed", {
        error: err instanceof Error ? err.message : String(err),
      });
    });
  }

  schedulerTimer = setInterval(() => {
    void recoverFailedWebhookDeliveries({ ...options, trigger: "scheduled" }).catch((err) => {
      log.error("[WebhookDeliveryRecovery] Scheduled sweep failed", {
        error: err instanceof Error ? err.message : String(err),
      });
    });
  }, intervalMs);

  if (typeof (schedulerTimer as { unref?: () => void }).unref === "function") {
    (schedulerTimer as { unref: () => void }).unref();
  }

  return stopWebhookDeliveryRecoveryScheduler;
}

export function stopWebhookDeliveryRecoveryScheduler(): void {
  if (schedulerTimer) {
    clearInterval(schedulerTimer);
    schedulerTimer = null;
  }
}

export function isWebhookDeliveryRecoverySchedulerRunning(): boolean {
  return schedulerTimer !== null;
}
