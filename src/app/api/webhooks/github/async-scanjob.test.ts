import { describe, it, expect, vi, beforeEach } from "vitest";
import { createHmac } from "crypto";

const { mockAddWebhookJob, mockAfter, mockScanJobs, mockWebhookEvents, mockWebhookDlq } =
  vi.hoisted(() => ({
    mockAddWebhookJob: vi.fn<(...args: any[]) => Promise<void>>(async () => {}),
    mockAfter: vi.fn(),
    mockScanJobs: [] as any[],
    mockWebhookEvents: new Set<string>(),
    mockWebhookDlq: [] as any[],
  }));

vi.mock("next/server", () => {
  class NextRequest {}
  class NextResponse {
    status: number;
    body: unknown;
    constructor(body: unknown, init?: { status?: number }) {
      this.body = body;
      this.status = init?.status ?? 200;
    }
    static json(body: unknown, init?: { status?: number }) {
      return {
        status: init?.status ?? 200,
        body,
        async json() {
          return body;
        },
        headers: new Headers(),
      };
    }
  }
  return { NextRequest, NextResponse, after: mockAfter };
});

vi.mock("@/lib/logger", () => {
  const logger = {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
    debug: vi.fn(),
    child: () => logger,
  };
  return { logger, createLogger: () => logger };
});

vi.mock("@/lib/queue/webhookQueue", () => ({
  addWebhookJob: mockAddWebhookJob,
}));

vi.mock("@/lib/github/webhook-ip-allowlist", () => ({
  verifyGithubWebhookSourceIp: vi.fn(async () => ({ allowed: true, clientIp: "127.0.0.1" })),
}));

vi.mock("@/lib/middleware/error-handler", () => ({
  AppError: class AppError extends Error {
    statusCode: number;
    constructor(msg: string, code = 400) {
      super(msg);
      this.statusCode = code;
    }
  },
  withErrorHandler:
    (fn: (...args: unknown[]) => unknown) =>
    async (...args: unknown[]) => {
      try {
        return await fn(...args);
      } catch (err: any) {
        return {
          status: err?.statusCode || 500,
          async json() {
            return { error: err?.message || "Internal error" };
          },
        };
      }
    },
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: (fn: (...args: unknown[]) => unknown) => fn,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    webhookEvent: {
      findUnique: vi.fn(async ({ where }: any) =>
        mockWebhookEvents.has(where.deliveryId)
          ? { deliveryId: where.deliveryId, processedAt: null }
          : null,
      ),
      create: vi.fn(async ({ data }: any) => {
        if (mockWebhookEvents.has(data.deliveryId)) {
          throw Object.assign(new Error("Unique violation"), { code: "P2002" });
        }
        mockWebhookEvents.add(data.deliveryId);
        return { id: `we-${mockWebhookEvents.size}`, ...data };
      }),
      deleteMany: vi.fn(async ({ where }: any) => {
        mockWebhookEvents.delete(where.deliveryId);
        return { count: 1 };
      }),
    },
    webhookDlq: {
      create: vi.fn(async ({ data }: any) => {
        mockWebhookDlq.push(data);
        return { id: `dlq-${mockWebhookDlq.length}`, ...data };
      }),
    },
    webhookDelivery: {
      upsert: vi.fn(async () => ({})),
    },
    scanJob: {
      findFirst: vi.fn(async ({ where }: any) => {
        const statuses: string[] = where?.status?.in ?? [];
        return (
          mockScanJobs.find(
            (j) =>
              (!where?.commitKey || j.commitKey === where.commitKey) &&
              (statuses.length === 0 || statuses.includes(j.status)),
          ) ?? null
        );
      }),
      create: vi.fn(async ({ data }: any) => {
        const record = { id: `sj-${mockScanJobs.length + 1}`, createdAt: new Date(), ...data };
        mockScanJobs.push(record);
        return record;
      }),
    },
  },
}));

import * as webhookRoute from "./route";

function signPayload(body: string, secret: string): string {
  return "sha256=" + createHmac("sha256", secret).update(body, "utf8").digest("hex");
}

function makeRequest(body: string, deliveryId: string, secret: string) {
  return {
    headers: new Headers({
      "x-github-event": "pull_request",
      "x-github-delivery": deliveryId,
      "x-hub-signature-256": signPayload(body, secret),
      "content-type": "application/json",
    }),
    async text() {
      return body;
    },
  } as any;
}

describe("GitHub webhook async ScanJob enqueue", () => {
  const secret = "test-webhook-secret-123";
  const payload = JSON.stringify({
    action: "opened",
    repository: { id: 100, full_name: "acme/secureflow" },
    pull_request: { id: 200, number: 55, head: { sha: "commit-abc-55" } },
    installation: { id: 999 },
  });

  beforeEach(() => {
    vi.clearAllMocks();
    process.env.GITHUB_WEBHOOK_SECRET = secret;
    delete process.env.WEBHOOK_USE_AFTER_HOOK;
    mockScanJobs.length = 0;
    mockWebhookEvents.clear();
    mockWebhookDlq.length = 0;
  });

  it("persists a PENDING ScanJob and responds 202 in well under 1 second", async () => {
    const start = Date.now();
    const res = await webhookRoute.POST(makeRequest(payload, "del-fast-1", secret));
    const elapsedMs = Date.now() - start;
    const json = await res.json();

    expect(res.status).toBe(202);
    expect(elapsedMs).toBeLessThan(1000);
    expect(json.status).toBe("queued");
    expect(json.scanJobId).toBe("sj-1");
    expect(mockScanJobs).toHaveLength(1);
    expect(mockScanJobs[0].status).toBe("PENDING");
    expect(mockAddWebhookJob).toHaveBeenCalledTimes(1);
    expect(mockAddWebhookJob.mock.calls[0][0].scanJobId).toBe("sj-1");
  });

  it("deduplicates concurrent deliveries for the same PR commit without double-queuing", async () => {
    const res1 = await webhookRoute.POST(makeRequest(payload, "del-commit-a", secret));
    const res2 = await webhookRoute.POST(makeRequest(payload, "del-commit-b", secret));
    const json1 = await res1.json();
    const json2 = await res2.json();

    expect(res1.status).toBe(202);
    expect(res2.status).toBe(202);
    expect(json2.scanJobId).toBe(json1.scanJobId);
    expect(json2.deduplicated).toBe(true);
    expect(mockScanJobs).toHaveLength(1);
    expect(mockAddWebhookJob).toHaveBeenCalledTimes(1);
  });

  it("schedules Next.js after() fallback on BullMQ failure when WEBHOOK_USE_AFTER_HOOK=true", async () => {
    process.env.WEBHOOK_USE_AFTER_HOOK = "true";
    mockAddWebhookJob.mockRejectedValueOnce(new Error("Redis unavailable"));

    const res = await webhookRoute.POST(makeRequest(payload, "del-after-1", secret));
    const json = await res.json();

    expect(res.status).toBe(202);
    expect(json.scanJobId).toBe("sj-1");
    expect(mockAfter).toHaveBeenCalledTimes(1);
    expect(mockWebhookDlq).toHaveLength(1);
  });
});
