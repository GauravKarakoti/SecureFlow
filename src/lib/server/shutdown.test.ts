import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_SERVER_SHUTDOWN_TIMEOUT_MS,
  beginServerShutdown,
  handleServerShutdown,
  isServerShuttingDown,
  resetServerShutdownState,
  resolveServerShutdownTimeoutMs,
  setupServerSignalHandlers,
  type ServerShutdownResult,
} from "./shutdown";
import {
  clearInFlightScans,
  getInFlightScanCount,
  registerInFlightScan,
  unregisterInFlightScan,
} from "@/lib/queue/in-flight-scans";

const { mockReleaseLock, mockCloseQueueRedis } = vi.hoisted(() => ({
  mockReleaseLock: vi.fn(async () => true),
  mockCloseQueueRedis: vi.fn(async () => undefined),
}));

vi.mock("@/lib/queue/lock", () => ({
  releaseLock: mockReleaseLock,
}));

vi.mock("@/lib/queue/redis", () => ({
  redis: {
    get: vi.fn(async () => null),
    set: vi.fn(async () => "OK"),
    del: vi.fn(async () => 1),
    incr: vi.fn(async () => 1),
    expire: vi.fn(async () => 1),
  },
  closeQueueRedis: mockCloseQueueRedis,
}));

vi.mock("bullmq", () => ({
  Queue: class {
    add = vi.fn(async () => ({}));
  },
  Worker: class {
    close = vi.fn(async () => {});
    pause = vi.fn(async () => {});
    on = vi.fn();
  },
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: (fn: (req: NextRequest) => Promise<Response>) => fn,
  TIERS: {
    WEBHOOK: { limit: 50, windowSeconds: 60 },
  },
}));

vi.mock("@/lib/queue/webhookQueue", () => ({
  addWebhookJob: vi.fn(async () => {}),
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    $queryRaw: vi.fn(async () => [{ "?column?": 1 }]),
    scanJob: {
      updateMany: vi.fn(async () => ({ count: 0 })),
    },
  },
}));

import { POST as githubWebhookPost } from "@/app/api/webhooks/github/route";
import { POST as gitlabWebhookPost } from "@/app/api/webhooks/gitlab/route";
import { POST as bitbucketWebhookPost } from "@/app/api/webhooks/bitbucket/route";
import { POST as genericWebhookPost } from "@/app/api/webhooks/generic/route";
import { GET as readyGet } from "@/app/api/ready/route";

describe("Server SIGTERM graceful shutdown (#2547)", () => {
  beforeEach(() => {
    resetServerShutdownState();
    clearInFlightScans();
    vi.clearAllMocks();
  });

  afterEach(() => {
    resetServerShutdownState();
    clearInFlightScans();
    vi.unstubAllEnvs();
    vi.useRealTimers();
  });

  it("resolves configurable grace period with SHUTDOWN_GRACE_PERIOD_MS precedence", () => {
    vi.stubEnv("SHUTDOWN_GRACE_PERIOD_MS", "");
    vi.stubEnv("SERVER_SHUTDOWN_TIMEOUT_MS", "");
    vi.stubEnv("WORKER_SHUTDOWN_TIMEOUT_MS", "");
    expect(resolveServerShutdownTimeoutMs()).toBe(DEFAULT_SERVER_SHUTDOWN_TIMEOUT_MS);

    vi.stubEnv("WORKER_SHUTDOWN_TIMEOUT_MS", "15000");
    expect(resolveServerShutdownTimeoutMs()).toBe(15_000);

    vi.stubEnv("SERVER_SHUTDOWN_TIMEOUT_MS", "12000");
    expect(resolveServerShutdownTimeoutMs()).toBe(12_000);

    vi.stubEnv("SHUTDOWN_GRACE_PERIOD_MS", "8000");
    expect(resolveServerShutdownTimeoutMs()).toBe(8_000);
    expect(resolveServerShutdownTimeoutMs(4500)).toBe(4_500);
  });

  it("handles a simulated SIGTERM signal and returns 503 for new webhooks and /api/ready", async () => {
    let resolvedResult: ServerShutdownResult | null = null;
    let resolveDone!: () => void;
    const donePromise = new Promise<void>((resolve) => {
      resolveDone = resolve;
    });
    const detach = setupServerSignalHandlers({
      forceRegister: true,
      exitOnComplete: false,
      timeoutMs: 2_000,
      onShutdownComplete: (result) => {
        resolvedResult = result;
        resolveDone();
      },
    });

    try {
      expect(isServerShuttingDown()).toBe(false);

      // Simulate SIGTERM received by the server process
      process.emit("SIGTERM");

      expect(isServerShuttingDown()).toBe(true);

      const req = new NextRequest("http://localhost:9002/api/webhooks/github", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-github-event": "pull_request",
          "x-github-delivery": "delivery-shutdown-test",
        },
        body: JSON.stringify({ action: "opened" }),
      });

      const ghRes = await githubWebhookPost(req);
      expect(ghRes.status).toBe(503);
      expect(ghRes.headers.get("retry-after")).toBe("30");
      const ghBody = await ghRes.json();
      expect(ghBody.code).toBe("SERVICE_UNAVAILABLE_SHUTTING_DOWN");

      const glRes = await gitlabWebhookPost(
        new NextRequest("http://localhost:9002/api/webhooks/gitlab", { method: "POST" }),
      );
      expect(glRes.status).toBe(503);

      const bbRes = await bitbucketWebhookPost(
        new NextRequest("http://localhost:9002/api/webhooks/bitbucket", { method: "POST" }),
      );
      expect(bbRes.status).toBe(503);

      const genericRes = await genericWebhookPost(
        new NextRequest("http://localhost:9002/api/webhooks/generic", { method: "POST" }),
      );
      expect(genericRes.status).toBe(503);

      const readyRes = await readyGet();
      expect(readyRes.status).toBe(503);
      const readyBody = await readyRes.json();
      expect(readyBody.status).toBe("shutting_down");

      await donePromise;
      expect(resolvedResult).not.toBeNull();
      expect(resolvedResult?.signal).toBe("SIGTERM");
      expect(resolvedResult?.timedOut).toBe(false);
    } finally {
      detach();
    }
  });

  it("waits for running scans within grace period without failing them", async () => {
    const failCheckRun = vi.fn().mockResolvedValue(undefined);
    const dbUpdateMany = vi.fn().mockResolvedValue({ count: 0 });

    const scanId = "pr-scan:acme/repo:99";
    registerInFlightScan({
      id: scanId,
      scanJobId: "scan-job-99",
      repositoryFullName: "acme/repo",
      owner: "acme",
      repo: "repo",
      prNumber: 99,
      headSha: "deadbeef",
      lockKey: scanId,
      lockToken: "lock-99",
      failCheckRun,
    });

    const shutdownPromise = handleServerShutdown("SIGTERM", {
      timeoutMs: 1_000,
      db: { scanJob: { updateMany: dbUpdateMany } },
    });

    expect(isServerShuttingDown()).toBe(true);

    setTimeout(() => {
      unregisterInFlightScan(scanId);
    }, 25);

    const result = await shutdownPromise;

    expect(result.timedOut).toBe(false);
    expect(result.remainingScansAtTimeout).toBe(0);
    expect(failCheckRun).not.toHaveBeenCalled();
    expect(dbUpdateMany).not.toHaveBeenCalled();
    expect(mockReleaseLock).not.toHaveBeenCalled();
    expect(mockCloseQueueRedis).toHaveBeenCalledTimes(1);
  });

  it("marks unfinished scans and Check Runs as failed with clear message when grace period expires", async () => {
    vi.stubEnv("SHUTDOWN_GRACE_PERIOD_MS", "40");

    const failCheckRun = vi.fn().mockResolvedValue(undefined);
    const lockHeartbeatStop = vi.fn();
    const dbUpdateMany = vi.fn().mockResolvedValue({ count: 1 });

    registerInFlightScan({
      id: "pr-scan:acme/repo:101",
      scanJobId: "scan-job-101",
      repositoryFullName: "acme/repo",
      owner: "acme",
      repo: "repo",
      prNumber: 101,
      headSha: "cafebabe",
      checkRunId: 55501,
      lockKey: "pr-scan:acme/repo:101",
      lockToken: "lock-101",
      lockHeartbeat: { stop: lockHeartbeatStop },
      failCheckRun,
    });

    const result = await handleServerShutdown("SIGTERM", {
      db: { scanJob: { updateMany: dbUpdateMany } },
    });

    expect(result.timedOut).toBe(true);
    expect(result.timeoutMs).toBe(40);
    expect(result.remainingScansAtTimeout).toBe(1);

    expect(lockHeartbeatStop).toHaveBeenCalledTimes(1);
    expect(mockReleaseLock).toHaveBeenCalledWith("pr-scan:acme/repo:101", "lock-101");

    expect(failCheckRun).toHaveBeenCalledTimes(1);
    expect(failCheckRun.mock.calls[0][0]).toContain("SIGTERM");
    expect(failCheckRun.mock.calls[0][0]).toContain("40ms shutdown grace period");

    expect(dbUpdateMany).toHaveBeenCalledWith({
      where: {
        id: "scan-job-101",
        status: { in: ["PENDING", "RUNNING"] },
      },
      data: expect.objectContaining({
        status: "FAILED",
        error: expect.stringContaining("40ms shutdown grace period"),
        completedAt: expect.any(Date),
      }),
    });

    // Unfinished scan is removed from active tracking so it never stays in-progress
    expect(getInFlightScanCount()).toBe(0);
    expect(mockCloseQueueRedis).toHaveBeenCalledTimes(1);
  });

  it("deduplicates concurrent shutdown signals idempotently", async () => {
    beginServerShutdown("SIGTERM");
    const first = handleServerShutdown("SIGTERM", { timeoutMs: 500 });
    const second = handleServerShutdown("SIGINT", { timeoutMs: 500 });
    expect(first).toBe(second);
    const result = await first;
    expect(result.signal).toBe("SIGTERM");
  });
});
