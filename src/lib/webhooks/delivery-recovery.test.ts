import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

const mockLoggerInfo = vi.hoisted(() => vi.fn());
const mockLoggerWarn = vi.hoisted(() => vi.fn());
const mockLoggerError = vi.hoisted(() => vi.fn());

vi.mock("@/lib/logger", () => ({
  createLogger: () => ({
    info: (...args: unknown[]) => mockLoggerInfo(...args),
    warn: (...args: unknown[]) => mockLoggerWarn(...args),
    error: (...args: unknown[]) => mockLoggerError(...args),
    debug: vi.fn(),
    child: vi.fn(),
  }),
  logger: {
    info: (...args: unknown[]) => mockLoggerInfo(...args),
    warn: (...args: unknown[]) => mockLoggerWarn(...args),
    error: (...args: unknown[]) => mockLoggerError(...args),
    debug: vi.fn(),
    child: vi.fn(),
  },
}));

const mockCreateGitHubAppClient = vi.hoisted(() => vi.fn());

vi.mock("@/lib/github/app-auth", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/github/app-auth")>();
  return {
    ...actual,
    createGitHubAppClient: (...args: unknown[]) => mockCreateGitHubAppClient(...args),
  };
});

import { WebhookConfigurationError } from "@/lib/github/app-auth";
import {
  _resetRecoveryAttemptsForTest,
  extractNextCursor,
  isRecoverableFailedHookDelivery,
  isWebhookDeliveryRecoveryEnabled,
  isWebhookDeliveryRecoverySchedulerRunning,
  recoverFailedWebhookDeliveries,
  resolveWebhookRecoveryConfig,
  startWebhookDeliveryRecoveryScheduler,
  stopWebhookDeliveryRecoveryScheduler,
  type GitHubHookDelivery,
} from "./delivery-recovery";
import { RedisClientLike } from "../github/webhook-dedup";

const BASE_NOW = new Date("2026-12-25T12:00:00.000Z").getTime();

function isoMinutesAgo(minutes: number): string {
  return new Date(BASE_NOW - minutes * 60_000).toISOString();
}

describe("Webhook Delivery Recovery (#3206)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _resetRecoveryAttemptsForTest();
    stopWebhookDeliveryRecoveryScheduler();
  });

  afterEach(() => {
    stopWebhookDeliveryRecoveryScheduler();
  });

  describe("Configuration and helpers", () => {
    it("resolves defaults and bounds env configuration values", () => {
      const defaults = resolveWebhookRecoveryConfig({});
      expect(defaults.enabled).toBe(true);
      expect(defaults.intervalMs).toBe(300_000);
      expect(defaults.windowMinutes).toBe(120);
      expect(defaults.maxAttempts).toBe(3);
      expect(defaults.maxRedeliveriesPerRun).toBe(25);

      const custom = resolveWebhookRecoveryConfig({
        WEBHOOK_RECOVERY_ENABLED: "false",
        WEBHOOK_RECOVERY_INTERVAL_MS: "60000",
        WEBHOOK_RECOVERY_WINDOW_MINUTES: "99999",
        WEBHOOK_RECOVERY_MAX_ATTEMPTS: "5",
        WEBHOOK_RECOVERY_MAX_PER_RUN: "40",
      });
      expect(custom.enabled).toBe(false);
      expect(custom.intervalMs).toBe(60_000);
      expect(custom.windowMinutes).toBe(4_320); // clamped to 3 days
      expect(custom.maxAttempts).toBe(5);
      expect(custom.maxRedeliveriesPerRun).toBe(40);
      expect(isWebhookDeliveryRecoveryEnabled({ WEBHOOK_RECOVERY_ENABLED: "0" })).toBe(false);
    });

    it("extracts cursor from GitHub Link header", () => {
      const header =
        '<https://api.github.com/app/hook/deliveries?cursor=v1_abc123&per_page=100>; rel="next", <https://api.github.com/app/hook/deliveries>; rel="first"';
      expect(extractNextCursor(header)).toBe("v1_abc123");
      expect(extractNextCursor('<https://api.github.com/x>; rel="prev"')).toBeUndefined();
      expect(extractNextCursor(undefined)).toBeUndefined();
    });

    it("classifies outage failures cleanly while skipping 2xx, ping, and 4xx client errors", () => {
      const base: GitHubHookDelivery = {
        id: 1,
        guid: "guid-1",
        delivered_at: isoMinutesAgo(5),
        event: "pull_request",
        status_code: 502,
        status: "Invalid HTTP Response: 502",
      };
      expect(isRecoverableFailedHookDelivery(base)).toBe(true);
      expect(isRecoverableFailedHookDelivery({ ...base, status_code: 503 })).toBe(true);
      expect(isRecoverableFailedHookDelivery({ ...base, status_code: 0, status: "timedout" })).toBe(
        true,
      );
      expect(isRecoverableFailedHookDelivery({ ...base, status_code: 429 })).toBe(true);
      expect(isRecoverableFailedHookDelivery({ ...base, status_code: 202, status: "OK" })).toBe(
        false,
      );
      expect(isRecoverableFailedHookDelivery({ ...base, status_code: 401 })).toBe(false);
      expect(isRecoverableFailedHookDelivery({ ...base, status_code: 400 })).toBe(false);
      expect(isRecoverableFailedHookDelivery({ ...base, event: "ping", status_code: 500 })).toBe(
        false,
      );
    });
  });

  describe("recoverFailedWebhookDeliveries", () => {
    it("skips gracefully when GitHub App credentials are missing", async () => {
      mockCreateGitHubAppClient.mockImplementationOnce(() => {
        throw new WebhookConfigurationError("GITHUB_APP_ID is not set");
      });

      const res = await recoverFailedWebhookDeliveries({
        now: () => BASE_NOW,
        db: null,
        redisClient: null,
      });

      expect(res.status).toBe("skipped_unconfigured");
      expect(res.redeliveredCount).toBe(0);
    });

    it("lists deliveries via App JWT client, paginates within window, and stops at cutoff", async () => {
      const page1: GitHubHookDelivery[] = [
        {
          id: 1001,
          guid: "guid-pr-502",
          delivered_at: isoMinutesAgo(10),
          event: "pull_request",
          action: "opened",
          status_code: 502,
          status: "Invalid HTTP Response: 502",
        },
        {
          id: 1002,
          guid: "guid-pr-ok",
          delivered_at: isoMinutesAgo(12),
          event: "pull_request",
          status_code: 202,
          status: "OK",
        },
      ];
      const page2: GitHubHookDelivery[] = [
        {
          id: 999,
          guid: "guid-pr-timeout",
          delivered_at: isoMinutesAgo(30),
          event: "pull_request",
          status_code: 0,
          status: "timedout",
        },
        {
          id: 900,
          guid: "guid-too-old",
          delivered_at: isoMinutesAgo(240), // outside 120m window
          event: "pull_request",
          status_code: 500,
          status: "Invalid HTTP Response: 500",
        },
      ];
      const page3ShouldNotFetch: GitHubHookDelivery[] = [
        {
          id: 800,
          guid: "guid-page3",
          delivered_at: isoMinutesAgo(300),
          event: "pull_request",
          status_code: 500,
        },
      ];

      const mockRequest = vi.fn(async (route: string, params?: Record<string, unknown>) => {
        if (route === "GET /app/hook/deliveries") {
          if (!params?.cursor) {
            return {
              status: 200,
              data: page1,
              headers: {
                "x-ratelimit-remaining": "4900",
                link: '<https://api.github.com/app/hook/deliveries?cursor=page2>; rel="next"',
              },
            };
          }
          if (params.cursor === "page2") {
            return {
              status: 200,
              data: page2,
              headers: {
                "x-ratelimit-remaining": "4899",
                link: '<https://api.github.com/app/hook/deliveries?cursor=page3>; rel="next"',
              },
            };
          }
          return { status: 200, data: page3ShouldNotFetch, headers: {} };
        }
        if (route === "POST /app/hook/deliveries/{delivery_id}/attempts") {
          return {
            status: 202,
            data: {},
            headers: { "x-ratelimit-remaining": "4890" },
          };
        }
        throw new Error(`Unexpected route ${route}`);
      });

      mockCreateGitHubAppClient.mockReturnValue({ octokit: { request: mockRequest } });

      const res = await recoverFailedWebhookDeliveries({
        trigger: "scheduled",
        windowMinutes: 120,
        delayBetweenRequestsMs: 0,
        now: () => BASE_NOW,
        db: {
          webhookEvent: { findMany: vi.fn().mockResolvedValue([]) },
          auditLog: { create: vi.fn().mockResolvedValue({}) },
        },
        redisClient: null,
      });

      expect(mockCreateGitHubAppClient).toHaveBeenCalledTimes(1);
      expect(res.status).toBe("completed");
      expect(res.scannedDeliveries).toBe(3); // 2 on page1 + 1 in-window on page2
      expect(res.failedInWindow).toBe(2);
      expect(res.redeliveredCount).toBe(2);
      expect(res.redeliveredIds).toEqual(["guid-pr-502", "guid-pr-timeout"]);

      expect(mockRequest).toHaveBeenCalledWith(
        "POST /app/hook/deliveries/{delivery_id}/attempts",
        expect.objectContaining({ delivery_id: 1001 }),
      );
      expect(mockRequest).toHaveBeenCalledWith(
        "POST /app/hook/deliveries/{delivery_id}/attempts",
        expect.objectContaining({ delivery_id: 999 }),
      );
      expect(mockRequest).not.toHaveBeenCalledWith(
        "POST /app/hook/deliveries/{delivery_id}/attempts",
        expect.objectContaining({ delivery_id: 900 }),
      );
      expect(mockRequest).not.toHaveBeenCalledWith(
        "GET /app/hook/deliveries",
        expect.objectContaining({ cursor: "page3" }),
      );

      expect(mockLoggerInfo).toHaveBeenCalledWith(
        "[WebhookDeliveryRecovery] Sweep completed",
        expect.objectContaining({
          scannedDeliveries: 3,
          failedInWindow: 2,
          redeliveredCount: 2,
        }),
      );
    });

    it("never reprocesses deliveries already present in WebhookEvent or Redis deduplication or already succeeded in history", async () => {
      const deliveries: GitHubHookDelivery[] = [
        {
          id: 2001,
          guid: "guid-already-db",
          delivered_at: isoMinutesAgo(5),
          event: "pull_request",
          status_code: 500,
        },
        {
          id: 2002,
          guid: "guid-already-redis",
          delivered_at: isoMinutesAgo(6),
          event: "pull_request",
          status_code: 503,
        },
        {
          id: 2003,
          guid: "guid-recovered-later",
          redelivery: true,
          delivered_at: isoMinutesAgo(4),
          event: "pull_request",
          status_code: 202,
          status: "OK",
        },
        {
          id: 2004,
          guid: "guid-recovered-later",
          delivered_at: isoMinutesAgo(8),
          event: "pull_request",
          status_code: 502,
        },
        {
          id: 2005,
          guid: "guid-needs-recovery",
          delivered_at: isoMinutesAgo(9),
          event: "pull_request",
          status_code: 504,
        },
      ];

      const mockRequest = vi.fn(async (route: string) => {
        if (route === "GET /app/hook/deliveries") {
          return {
            status: 200,
            data: deliveries,
            headers: { "x-ratelimit-remaining": "4000" },
          };
        }
        return { status: 202, data: {}, headers: { "x-ratelimit-remaining": "3999" } };
      });

      const redisStore = new Map<string, string>([["webhook:delivery:guid-already-redis", "1"]]);
      const mockRedis = {
        set: vi.fn(async (k: string, v: string, _ex?: string, _ttl?: number, nx?: string) => {
          if (nx === "NX" && redisStore.has(k)) return null;
          redisStore.set(k, v);
          return "OK";
        }),
        get: vi.fn(async (k: string) => redisStore.get(k) ?? null),
        del: vi.fn(async (k: string) => {
          redisStore.delete(k);
          return 1;
        }),
        incr: vi.fn(async (k: string) => {
          const next = Number(redisStore.get(k) ?? 0) + 1;
          redisStore.set(k, String(next));
          return next;
        }),
        expire: vi.fn(async () => 1),
      } as unknown as RedisClientLike;

      const res = await recoverFailedWebhookDeliveries({
        appClient: { octokit: { request: mockRequest } },
        delayBetweenRequestsMs: 0,
        now: () => BASE_NOW,
        db: {
          webhookEvent: {
            findMany: vi
              .fn()
              .mockResolvedValue([
                { deliveryId: "guid-already-db", processedAt: new Date(BASE_NOW - 10_000) },
              ]),
          },
        },
        redisClient: mockRedis,
      });

      expect(res.alreadySucceededSkipped).toBe(1);
      expect(res.alreadyProcessedSkipped).toBe(2);
      expect(res.redeliveredCount).toBe(1);
      expect(res.redeliveredIds).toEqual(["guid-needs-recovery"]);
      expect(mockRequest).toHaveBeenCalledTimes(2); // 1 GET + 1 POST
    });

    it("caps redelivery attempts per delivery to a configurable maximum", async () => {
      const deliveries: GitHubHookDelivery[] = [
        {
          id: 3001,
          guid: "guid-repeat-fail",
          delivered_at: isoMinutesAgo(10),
          event: "pull_request",
          status_code: 502,
        },
      ];

      const mockRequest = vi.fn(async (route: string) => {
        if (route === "GET /app/hook/deliveries") {
          return { status: 200, data: deliveries, headers: { "x-ratelimit-remaining": "4000" } };
        }
        return { status: 202, data: {}, headers: { "x-ratelimit-remaining": "3999" } };
      });

      const runArgs = {
        appClient: { octokit: { request: mockRequest } },
        maxAttempts: 2,
        delayBetweenRequestsMs: 0,
        now: () => BASE_NOW,
        db: { webhookEvent: { findMany: vi.fn().mockResolvedValue([]) } },
        redisClient: null,
      };

      const run1 = await recoverFailedWebhookDeliveries(runArgs);
      const run2 = await recoverFailedWebhookDeliveries(runArgs);
      const run3 = await recoverFailedWebhookDeliveries(runArgs);

      expect(run1.redeliveredCount).toBe(1);
      expect(run2.redeliveredCount).toBe(1);
      expect(run3.redeliveredCount).toBe(0);
      expect(run3.maxAttemptsSkipped).toBe(1);
    });

    it("respects GitHub rate limits by stopping when reserve is reached or 429/403 occurs", async () => {
      const deliveries: GitHubHookDelivery[] = [
        {
          id: 4001,
          guid: "guid-rl-1",
          delivered_at: isoMinutesAgo(5),
          event: "pull_request",
          status_code: 500,
        },
        {
          id: 4002,
          guid: "guid-rl-2",
          delivered_at: isoMinutesAgo(6),
          event: "pull_request",
          status_code: 500,
        },
        {
          id: 4003,
          guid: "guid-rl-3",
          delivered_at: isoMinutesAgo(7),
          event: "pull_request",
          status_code: 500,
        },
      ];

      const mockRequest = vi.fn(async (route: string, params?: Record<string, unknown>) => {
        if (route === "GET /app/hook/deliveries") {
          return { status: 200, data: deliveries, headers: { "x-ratelimit-remaining": "60" } };
        }
        if (params?.delivery_id === 4001) {
          return { status: 202, data: {}, headers: { "x-ratelimit-remaining": "55" } };
        }
        const rateErr = Object.assign(new Error("API rate limit exceeded"), {
          status: 429,
          response: { status: 429, headers: { "retry-after": "30" } },
        });
        throw rateErr;
      });

      const res = await recoverFailedWebhookDeliveries({
        appClient: { octokit: { request: mockRequest } },
        rateLimitReserve: 50,
        delayBetweenRequestsMs: 0,
        now: () => BASE_NOW,
        db: { webhookEvent: { findMany: vi.fn().mockResolvedValue([]) } },
        redisClient: null,
      });

      expect(res.status).toBe("rate_limited");
      expect(res.rateLimited).toBe(true);
      expect(res.retryAfterMs).toBe(30_000);
      expect(res.redeliveredCount).toBe(1);
      expect(res.rateLimitSkipped).toBe(2);
      expect(mockRequest).not.toHaveBeenCalledWith(
        "POST /app/hook/deliveries/{delivery_id}/attempts",
        expect.objectContaining({ delivery_id: 4003 }),
      );
    });
  });

  describe("Scheduler lifecycle", () => {
    it("starts and stops background interval scheduler cleanly", () => {
      vi.useFakeTimers();
      try {
        expect(isWebhookDeliveryRecoverySchedulerRunning()).toBe(false);
        const stop = startWebhookDeliveryRecoveryScheduler({
          intervalMs: 15_000,
          runOnStart: false,
          db: null,
          redisClient: null,
        });
        expect(isWebhookDeliveryRecoverySchedulerRunning()).toBe(true);
        stop();
        expect(isWebhookDeliveryRecoverySchedulerRunning()).toBe(false);
      } finally {
        vi.useRealTimers();
      }
    });
  });
});
