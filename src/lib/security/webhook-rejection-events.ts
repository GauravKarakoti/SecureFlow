import { createHash, createHmac } from "node:crypto";
import type { NextRequest } from "next/server";
import prisma from "@/lib/prisma";
import { logger } from "@/lib/logger";
import { getClientIp, UNKNOWN_CLIENT_IP } from "@/lib/client-ip";

export const WEBHOOK_SECURITY_EVENT_TYPE = "WEBHOOK_SIGNATURE_REJECTED";
export const DEFAULT_MAX_EVENTS_PER_MINUTE = 60;
export const DEFAULT_MAX_EVENTS_PER_SOURCE_PER_MINUTE = 20;
export const DEFAULT_ALERT_THRESHOLD = 10;
export const DEFAULT_ALERT_WINDOW_SECONDS = 300;
export const DEFAULT_ALERT_COOLDOWN_SECONDS = 300;
const MAX_TRACKED_TIMESTAMPS = 5_000;
const MAX_SOURCE_COUNTERS = 2_000;

export interface WebhookRejectionAlertConfig {
  threshold: number;
  windowSeconds: number;
  cooldownSeconds: number;
  maxDbWritesPerMinute: number;
  maxDbWritesPerSourcePerMinute: number;
}

export interface RecordWebhookRejectionInput {
  req?: Pick<NextRequest, "headers"> | Request | null;
  clientIp?: string | null;
  reason: string;
  deliveryId?: string | null;
  eventType?: string | null;
  sourceSalt?: string | null;
  alertThreshold?: number;
  alertWindowSeconds?: number;
  alertCooldownSeconds?: number;
  maxDbWritesPerMinute?: number;
  maxDbWritesPerSourcePerMinute?: number;
  nowMs?: number;
  db?: typeof prisma;
  log?: Pick<typeof logger, "warn" | "error" | "info">;
}

export interface RecordWebhookRejectionResult {
  recorded: boolean;
  rateLimited: boolean;
  alertTriggered: boolean;
  sourceHash: string;
  reason: string;
  windowCount: number;
  threshold: number;
}

export interface WebhookSecurityEventRow {
  id: string;
  type: string;
  sourceHash: string;
  reason: string;
  deliveryId: string | null;
  eventType: string | null;
  createdAt: Date | string;
}

export interface WebhookSecuritySummary {
  total24h: number;
  total7d: number;
  totalAllTime: number;
  uniqueSources24h: number;
  reasonBreakdown: Array<{ reason: string; count: number }>;
  recentEvents: WebhookSecurityEventRow[];
  thresholdConfig: {
    threshold: number;
    windowSeconds: number;
    enabled: boolean;
  };
  thresholdExceeded: boolean;
}

interface RateWindowState {
  count: number;
  resetAtMs: number;
  warned: boolean;
}

const dbWriteState: {
  global: RateWindowState;
  perSource: Map<string, RateWindowState>;
  rejectionTimestampsMs: number[];
  lastAlertAtMs: number | null;
} = {
  global: { count: 0, resetAtMs: 0, warned: false },
  perSource: new Map(),
  rejectionTimestampsMs: [],
  lastAlertAtMs: null,
};

export function _resetWebhookSecurityEventsForTest(): void {
  dbWriteState.global = { count: 0, resetAtMs: 0, warned: false };
  dbWriteState.perSource.clear();
  dbWriteState.rejectionTimestampsMs = [];
  dbWriteState.lastAlertAtMs = null;
}

function parseNonNegativeInt(raw: string | undefined, fallback: number): number {
  if (!raw || !raw.trim()) return fallback;
  const parsed = Number(raw.trim());
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : fallback;
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw || !raw.trim()) return fallback;
  const parsed = Number(raw.trim());
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

export function resolveWebhookRejectionConfig(
  env: Record<string, string | undefined> = process.env,
): WebhookRejectionAlertConfig {
  return {
    threshold: parseNonNegativeInt(env.WEBHOOK_REJECTION_ALERT_THRESHOLD, DEFAULT_ALERT_THRESHOLD),
    windowSeconds: parsePositiveInt(
      env.WEBHOOK_REJECTION_ALERT_WINDOW_SECONDS,
      DEFAULT_ALERT_WINDOW_SECONDS,
    ),
    cooldownSeconds: DEFAULT_ALERT_COOLDOWN_SECONDS,
    maxDbWritesPerMinute: parsePositiveInt(
      env.WEBHOOK_SECURITY_EVENT_MAX_PER_MINUTE,
      DEFAULT_MAX_EVENTS_PER_MINUTE,
    ),
    maxDbWritesPerSourcePerMinute: DEFAULT_MAX_EVENTS_PER_SOURCE_PER_MINUTE,
  };
}

/**
 * Produces a stable, one-way hashed source identifier so raw client IPs are
 * never written into `security_events`.
 */
export function hashWebhookSource(
  rawSource: string | null | undefined,
  salt?: string | null,
): string {
  const normalized = (rawSource ?? "").trim().toLowerCase() || UNKNOWN_CLIENT_IP;
  const resolvedSalt =
    salt?.trim() || process.env.GITHUB_WEBHOOK_SECRET?.trim() || process.env.AUTH_SECRET?.trim();

  const digest = resolvedSalt
    ? createHmac("sha256", resolvedSalt).update(`webhook-source:${normalized}`).digest("hex")
    : createHash("sha256").update(`secureflow-webhook-source:${normalized}`).digest("hex");

  return digest.slice(0, 32);
}

function sanitizeReason(reason: string): string {
  const cleaned = String(reason || "UNKNOWN")
    .replace(/[\r\n\t{}[\]"]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return "UNKNOWN";
  return cleaned.length > 100 ? cleaned.slice(0, 100) : cleaned;
}

function sanitizeOptionalHeaderValue(value: string | null | undefined, maxLen = 64): string | null {
  if (!value) return null;
  const cleaned = String(value)
    .replace(/[\r\n\t{}[\]"]+/g, "")
    .trim();
  if (!cleaned) return null;
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

function checkDbWriteRateLimit(
  sourceHash: string,
  nowMs: number,
  maxGlobal: number,
  maxPerSource: number,
): { allowed: boolean; firstDropInWindow: boolean } {
  if (nowMs >= dbWriteState.global.resetAtMs) {
    dbWriteState.global = { count: 0, resetAtMs: nowMs + 60_000, warned: false };
    dbWriteState.perSource.clear();
  }

  let sourceWindow = dbWriteState.perSource.get(sourceHash);
  if (!sourceWindow || nowMs >= sourceWindow.resetAtMs) {
    if (dbWriteState.perSource.size >= MAX_SOURCE_COUNTERS) {
      dbWriteState.perSource.clear();
    }
    sourceWindow = { count: 0, resetAtMs: nowMs + 60_000, warned: false };
    dbWriteState.perSource.set(sourceHash, sourceWindow);
  }

  if (dbWriteState.global.count >= maxGlobal || sourceWindow.count >= maxPerSource) {
    const firstDropInWindow = !dbWriteState.global.warned && !sourceWindow.warned;
    dbWriteState.global.warned = true;
    sourceWindow.warned = true;
    return { allowed: false, firstDropInWindow };
  }

  dbWriteState.global.count += 1;
  sourceWindow.count += 1;
  return { allowed: true, firstDropInWindow: false };
}

function recordSlidingWindowRejection(nowMs: number, windowSeconds: number): number {
  const cutoffMs = nowMs - windowSeconds * 1000;
  dbWriteState.rejectionTimestampsMs = dbWriteState.rejectionTimestampsMs.filter(
    (ts) => ts >= cutoffMs && ts <= nowMs + 60_000,
  );
  dbWriteState.rejectionTimestampsMs.push(nowMs);
  if (dbWriteState.rejectionTimestampsMs.length > MAX_TRACKED_TIMESTAMPS) {
    dbWriteState.rejectionTimestampsMs = dbWriteState.rejectionTimestampsMs.slice(
      dbWriteState.rejectionTimestampsMs.length - MAX_TRACKED_TIMESTAMPS,
    );
  }
  return dbWriteState.rejectionTimestampsMs.length;
}

async function notifyAdminsOfWebhookProbing(
  db: typeof prisma,
  details: {
    count: number;
    threshold: number;
    windowSeconds: number;
    sourceHash: string;
    reason: string;
  },
): Promise<void> {
  if (!db?.organizationMember?.findMany || !db?.notification?.create) {
    return;
  }
  const admins = (await db.organizationMember.findMany({
    where: { role: { in: ["OWNER", "ADMIN"] } },
    select: { userId: true },
  })) as Array<{ userId: string }>;

  if (!Array.isArray(admins) || admins.length === 0) return;

  const title = "High rate of rejected GitHub webhook signatures";
  const message = `${details.count} webhook requests failed signature verification within ${details.windowSeconds}s (threshold: ${details.threshold}). Latest reason: ${details.reason} (source: ${details.sourceHash.slice(0, 12)}).`;

  await Promise.all(
    admins.map((member) =>
      db.notification
        .create({
          data: {
            userId: member.userId,
            type: "SECURITY_ALERT" as any,
            title,
            message,
            link: "/admin/security",
            readAt: null,
          },
        })
        .catch(() => {}),
    ),
  );
}

/**
 * Records a rejected GitHub webhook signature security event (`time`, `sourceHash`,
 * `reason`) without storing payload bodies, applies write rate limits against DB
 * flooding, and raises a configurable alert when probing thresholds are exceeded (#2730).
 */
export async function recordWebhookSignatureRejection(
  input: RecordWebhookRejectionInput,
): Promise<RecordWebhookRejectionResult> {
  const defaults = resolveWebhookRejectionConfig();
  const threshold =
    input.alertThreshold !== undefined ? Math.max(0, input.alertThreshold) : defaults.threshold;
  const windowSeconds =
    input.alertWindowSeconds !== undefined && input.alertWindowSeconds > 0
      ? input.alertWindowSeconds
      : defaults.windowSeconds;
  const cooldownSeconds =
    input.alertCooldownSeconds !== undefined && input.alertCooldownSeconds >= 0
      ? input.alertCooldownSeconds
      : defaults.cooldownSeconds;
  const maxDbWritesPerMinute =
    input.maxDbWritesPerMinute !== undefined && input.maxDbWritesPerMinute > 0
      ? input.maxDbWritesPerMinute
      : defaults.maxDbWritesPerMinute;
  const maxDbWritesPerSourcePerMinute =
    input.maxDbWritesPerSourcePerMinute !== undefined && input.maxDbWritesPerSourcePerMinute > 0
      ? input.maxDbWritesPerSourcePerMinute
      : defaults.maxDbWritesPerSourcePerMinute;

  const nowMs = input.nowMs ?? Date.now();
  const db = input.db ?? prisma;
  const log = input.log ?? logger;

  const rawIp =
    input.clientIp?.trim() ||
    (input.req?.headers ? getClientIp(input.req.headers as Headers) : UNKNOWN_CLIENT_IP);
  const sourceHash = hashWebhookSource(rawIp, input.sourceSalt);
  const reason = sanitizeReason(input.reason);
  const deliveryId = sanitizeOptionalHeaderValue(input.deliveryId, 64);
  const eventType = sanitizeOptionalHeaderValue(input.eventType, 48);

  const windowCount = recordSlidingWindowRejection(nowMs, windowSeconds);

  let alertTriggered = false;
  if (threshold > 0 && windowCount >= threshold) {
    const cooldownElapsed =
      dbWriteState.lastAlertAtMs === null ||
      nowMs - dbWriteState.lastAlertAtMs >= cooldownSeconds * 1000;

    if (cooldownElapsed) {
      alertTriggered = true;
      dbWriteState.lastAlertAtMs = nowMs;
      log.error("[SECURITY_ALERT] Webhook signature rejection threshold exceeded", {
        eventType: WEBHOOK_SECURITY_EVENT_TYPE,
        count: windowCount,
        threshold,
        windowSeconds,
        sourceHash,
        reason,
        deliveryId,
      });

      await notifyAdminsOfWebhookProbing(db, {
        count: windowCount,
        threshold,
        windowSeconds,
        sourceHash,
        reason,
      }).catch(() => {});
    }
  }

  const rate = checkDbWriteRateLimit(
    sourceHash,
    nowMs,
    maxDbWritesPerMinute,
    maxDbWritesPerSourcePerMinute,
  );

  if (!rate.allowed) {
    if (rate.firstDropInWindow) {
      log.warn(
        "[WebhookSecurityEvents] Rejection event write rate limit reached; throttling DB inserts to prevent flooding",
        {
          sourceHash,
          maxDbWritesPerMinute,
          maxDbWritesPerSourcePerMinute,
        },
      );
    }
    return {
      recorded: false,
      rateLimited: true,
      alertTriggered,
      sourceHash,
      reason,
      windowCount,
      threshold,
    };
  }

  try {
    if (db?.securityEvent?.create) {
      await db.securityEvent.create({
        data: {
          type: WEBHOOK_SECURITY_EVENT_TYPE,
          sourceHash,
          reason,
          deliveryId,
          eventType,
          createdAt: new Date(nowMs),
        },
      });
    }
    return {
      recorded: true,
      rateLimited: false,
      alertTriggered,
      sourceHash,
      reason,
      windowCount,
      threshold,
    };
  } catch (err) {
    log.warn("[WebhookSecurityEvents] Failed to persist security event", {
      sourceHash,
      reason,
      error: err instanceof Error ? err.message : String(err),
    });
    return {
      recorded: false,
      rateLimited: false,
      alertTriggered,
      sourceHash,
      reason,
      windowCount,
      threshold,
    };
  }
}

/**
 * Fetches aggregated signature-rejection counts and recent events for the Security page.
 */
export async function getWebhookSecuritySummary(
  options: { limit?: number; db?: typeof prisma; nowMs?: number } = {},
): Promise<WebhookSecuritySummary> {
  const db = options.db ?? prisma;
  const nowMs = options.nowMs ?? Date.now();
  const limit = Math.min(Math.max(options.limit ?? 50, 1), 100);
  const config = resolveWebhookRejectionConfig();

  const cutoff24h = new Date(nowMs - 24 * 60 * 60 * 1000);
  const cutoff7d = new Date(nowMs - 7 * 24 * 60 * 60 * 1000);
  const cutoffAlertWindow = new Date(nowMs - config.windowSeconds * 1000);

  const empty: WebhookSecuritySummary = {
    total24h: 0,
    total7d: 0,
    totalAllTime: 0,
    uniqueSources24h: 0,
    reasonBreakdown: [],
    recentEvents: [],
    thresholdConfig: {
      threshold: config.threshold,
      windowSeconds: config.windowSeconds,
      enabled: config.threshold > 0,
    },
    thresholdExceeded: false,
  };

  if (!db?.securityEvent?.count || !db?.securityEvent?.findMany) {
    return empty;
  }

  try {
    const baseWhere = { type: WEBHOOK_SECURITY_EVENT_TYPE };
    const [
      total24h,
      total7d,
      totalAllTime,
      windowCount,
      recentEvents,
      distinctSources,
      groupedReasons,
    ] = await Promise.all([
      db.securityEvent.count({ where: { ...baseWhere, createdAt: { gte: cutoff24h } } }),
      db.securityEvent.count({ where: { ...baseWhere, createdAt: { gte: cutoff7d } } }),
      db.securityEvent.count({ where: baseWhere }),
      config.threshold > 0
        ? db.securityEvent.count({ where: { ...baseWhere, createdAt: { gte: cutoffAlertWindow } } })
        : Promise.resolve(0),
      db.securityEvent.findMany({
        where: baseWhere,
        orderBy: { createdAt: "desc" },
        take: limit,
        select: {
          id: true,
          type: true,
          sourceHash: true,
          reason: true,
          deliveryId: true,
          eventType: true,
          createdAt: true,
        },
      }),
      db.securityEvent.findMany({
        where: { ...baseWhere, createdAt: { gte: cutoff24h } },
        distinct: ["sourceHash"],
        select: { sourceHash: true },
        take: 1000,
      }),
      typeof db.securityEvent.groupBy === "function"
        ? db.securityEvent.groupBy({
            by: ["reason"],
            where: { ...baseWhere, createdAt: { gte: cutoff7d } },
            _count: { _all: true },
          })
        : Promise.resolve([]),
    ]);

    const reasonBreakdown = Array.isArray(groupedReasons)
      ? groupedReasons
          .map((g: any) => ({
            reason: String(g.reason || "UNKNOWN"),
            count: Number(g._count?._all ?? 0),
          }))
          .sort((a, b) => b.count - a.count)
      : [];

    return {
      total24h,
      total7d,
      totalAllTime,
      uniqueSources24h: Array.isArray(distinctSources) ? distinctSources.length : 0,
      reasonBreakdown,
      recentEvents: Array.isArray(recentEvents) ? recentEvents : [],
      thresholdConfig: {
        threshold: config.threshold,
        windowSeconds: config.windowSeconds,
        enabled: config.threshold > 0,
      },
      thresholdExceeded: config.threshold > 0 && windowCount >= config.threshold,
    };
  } catch (err) {
    logger.warn("[WebhookSecurityEvents] Failed to query webhook security summary", {
      error: err instanceof Error ? err.message : String(err),
    });
    return empty;
  }
}
