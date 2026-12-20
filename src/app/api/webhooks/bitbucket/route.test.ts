/**
 * Integration tests for POST /api/webhooks/bitbucket (#1466, #2931).
 */

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createHmac } from "crypto";

// ── Mocks ─────────────────────────────────────────────────────────────────────

const {
  mockAddWebhookJob,
  mockScanJobs,
  mockWebhookEvents,
  mockWebhookDlq,
  mockWebhookDeliveries,
  mockRedisKeys,
  mockWebhookDlqFailOnce,
} = vi.hoisted(() => ({
  mockAddWebhookJob: vi.fn<(...args: any[]) => Promise<void>>(async () => {}),
  mockScanJobs: [] as any[],
  mockWebhookEvents: new Map<
    string,
    { id: string; deliveryId: string; processedAt: Date | null }
  >(),
  mockWebhookDlq: [] as any[],
  mockWebhookDeliveries: [] as any[],
  mockRedisKeys: new Map<string, string>(),
  mockWebhookDlqFailOnce: { value: false },
}));

vi.mock("@/lib/middleware/error-handler", () => {
  const AppError = class AppError extends Error {
    statusCode: number;
    constructor(msg: string, code = 400) {
      super(msg);
      this.statusCode = code;
    }
  };
  return {
    withErrorHandler:
      (fn: (...args: unknown[]) => unknown) =>
      async (...args: unknown[]) => {
        try {
          return await fn(...args);
        } catch (err: unknown) {
          const e = err as { statusCode?: number; message?: string };
          return new Response(JSON.stringify({ error: e.message }), {
            status: e.statusCode || 500,
            headers: { "Content-Type": "application/json" },
          });
        }
      },
    AppError,
  };
});

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: <T>(handler: T): T => handler,
}));

vi.mock("@/lib/logger", () => {
  const logger = {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
    debug: vi.fn(),
    child: () => logger,
  };
  return {
    logger,
    createLogger: () => logger,
  };
});

vi.mock("@/lib/redis", () => ({
  redis: {
    set: vi.fn(async (key: string, val: string, ...rest: unknown[]) => {
      if (rest.includes("NX") && mockRedisKeys.has(key)) {
        return null;
      }
      mockRedisKeys.set(key, val);
      return "OK";
    }),
    del: vi.fn(async (key: string) => {
      return mockRedisKeys.delete(key) ? 1 : 0;
    }),
  },
}));

vi.mock("@/lib/queue/webhookQueue", () => ({
  addWebhookJob: mockAddWebhookJob,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    webhookEvent: {
      findUnique: vi.fn(async ({ where }: any) => mockWebhookEvents.get(where.deliveryId) ?? null),
      create: vi.fn(async ({ data }: any) => {
        if (mockWebhookEvents.has(data.deliveryId)) {
          throw Object.assign(new Error("Unique constraint violation"), { code: "P2002" });
        }
        const row = {
          id: `we-${mockWebhookEvents.size + 1}`,
          deliveryId: data.deliveryId,
          processedAt: data.processedAt ?? null,
        };
        mockWebhookEvents.set(data.deliveryId, row);
        return row;
      }),
      deleteMany: vi.fn(async ({ where }: any) => {
        const existing = mockWebhookEvents.get(where.deliveryId);
        if (existing && (where.processedAt !== null || existing.processedAt === null)) {
          mockWebhookEvents.delete(where.deliveryId);
          return { count: 1 };
        }
        return { count: 0 };
      }),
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
    webhookDlq: {
      create: vi.fn(async ({ data }: any) => {
        if (mockWebhookDlqFailOnce.value) {
          mockWebhookDlqFailOnce.value = false;
          throw new Error("Postgres DLQ write failure");
        }
        mockWebhookDlq.push(data);
        return { id: `dlq-${mockWebhookDlq.length}`, ...data };
      }),
    },
    webhookDelivery: {
      create: vi.fn(async ({ data }: any) => {
        mockWebhookDeliveries.push(data);
        return { id: `wd-${mockWebhookDeliveries.length}`, ...data };
      }),
      deleteMany: vi.fn(async () => ({ count: 0 })),
    },
  },
}));

import { POST } from "./route";

const BB_SECRET = "bitbucket-hmac-secret-key";

let uuidSeq = 0;

function makeSig(body: string, secret: string = BB_SECRET): string {
  return `sha256=${createHmac("sha256", secret).update(body, "utf8").digest("hex")}`;
}

function makeBitbucketPayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    repository: { full_name: "org/repo" },
    actor: { nickname: "alice" },
    pullrequest: {
      id: 1,
      title: "New Feature",
      source: {
        branch: { name: "feat/security" },
        commit: { hash: "deadbeef1234" },
      },
      destination: {
        branch: { name: "main" },
      },
      links: {
        html: { href: "https://bitbucket.org/org/repo/pull-requests/1" },
      },
    },
    ...overrides,
  };
}

function makeBitbucketRequest(
  payload: Record<string, unknown>,
  eventKey: string,
  secret: string = BB_SECRET,
  requestUuid: string | null = `test-uuid-${++uuidSeq}`,
): Request {
  const body = JSON.stringify(payload);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Hub-Signature": makeSig(body, secret),
    "X-Event-Key": eventKey,
  };
  if (requestUuid !== null) {
    headers["X-Request-UUID"] = requestUuid;
  }
  return new Request("http://localhost/api/webhooks/bitbucket", {
    method: "POST",
    headers,
    body,
  });
}

describe("POST /api/webhooks/bitbucket", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    process.env.BITBUCKET_WEBHOOK_SECRET = BB_SECRET;
    mockScanJobs.length = 0;
    mockWebhookEvents.clear();
    mockWebhookDlq.length = 0;
    mockWebhookDeliveries.length = 0;
    mockRedisKeys.clear();
    mockWebhookDlqFailOnce.value = false;
  });

  it("returns 401 when X-Hub-Signature is missing", async () => {
    const req = new Request("http://localhost/api/webhooks/bitbucket", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Event-Key": "repo:push",
      },
      body: JSON.stringify({ repository: { full_name: "org/repo" } }),
    });
    const res = await POST(req as never);
    expect(res.status).toBe(401);
  });

  it("returns 401 when signature is invalid (tampered body)", async () => {
    const body = JSON.stringify({ repository: { full_name: "org/repo" } });
    const req = new Request("http://localhost/api/webhooks/bitbucket", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Hub-Signature": makeSig("different-body"),
        "X-Event-Key": "repo:push",
      },
      body,
    });
    const res = await POST(req as never);
    expect(res.status).toBe(401);
  });

  it("returns 200 for a valid repo:push event", async () => {
    const req = makeBitbucketRequest(
      { repository: { full_name: "org/repo" }, push: { changes: [] } },
      "repo:push",
    );
    const res = await POST(req as never);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("received");
  });

  it("persists ScanJob and enqueues job for valid pullrequest:created", async () => {
    const req = makeBitbucketRequest(
      makeBitbucketPayload(),
      "pullrequest:created",
      BB_SECRET,
      "bb-uuid-created-1",
    );
    const res = await POST(req as never);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("queued");
    expect(body.deliveryId).toBe("bitbucket:bb-uuid-created-1");
    expect(body.scanJobId).toBe("sj-1");
    expect(mockScanJobs).toHaveLength(1);
    expect(mockScanJobs[0]).toMatchObject({
      deliveryId: "bitbucket:bb-uuid-created-1",
      repositoryFullName: "org/repo",
      prNumber: 1,
      headSha: "deadbeef1234",
      commitKey: "pr:bitbucket:org/repo#1@deadbeef1234",
      status: "PENDING",
    });
    expect(mockAddWebhookJob).toHaveBeenCalledTimes(1);
    expect(mockAddWebhookJob.mock.calls[0][0]).toMatchObject({
      event: "scm_pull_request",
      deliveryId: "bitbucket:bb-uuid-created-1",
      scanJobId: "sj-1",
    });
    expect(mockAddWebhookJob.mock.calls[0][1]).toMatchObject({
      jobId: "delivery-bitbucket:bb-uuid-created-1",
      replaceFailed: true,
    });
  });

  it("persists ScanJob and enqueues job for valid pullrequest:updated", async () => {
    const req = makeBitbucketRequest(
      makeBitbucketPayload({
        pullrequest: {
          id: 1,
          title: "Updated PR",
          source: { branch: { name: "feat/security" }, commit: { hash: "feedface9999" } },
          destination: { branch: { name: "main" } },
        },
      }),
      "pullrequest:updated",
      BB_SECRET,
      "bb-uuid-updated-1",
    );
    const res = await POST(req as never);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("queued");
    expect(body.scanJobId).toBe("sj-1");
    expect(mockAddWebhookJob).toHaveBeenCalledTimes(1);
  });

  it("deduplicates duplicate X-Request-UUID deliveries without creating extra ScanJobs", async () => {
    const payload = makeBitbucketPayload();
    const res1 = await POST(
      makeBitbucketRequest(payload, "pullrequest:created", BB_SECRET, "dup-uuid-1") as never,
    );
    const res2 = await POST(
      makeBitbucketRequest(payload, "pullrequest:created", BB_SECRET, "dup-uuid-1") as never,
    );
    expect(res1.status).toBe(200);
    expect(res2.status).toBe(200);

    const body2 = await res2.json();
    expect(body2.status).toBe("duplicate");
    expect(mockScanJobs).toHaveLength(1);
    expect(mockAddWebhookJob).toHaveBeenCalledTimes(1);
    expect(mockWebhookDeliveries.some((d) => d.reasonCode === "DUPLICATE")).toBe(true);
  });

  it("coalesces concurrent deliveries for the same Bitbucket PR commit", async () => {
    const payload = makeBitbucketPayload();
    const res1 = await POST(
      makeBitbucketRequest(payload, "pullrequest:created", BB_SECRET, "commit-uuid-a") as never,
    );
    const res2 = await POST(
      makeBitbucketRequest(payload, "pullrequest:updated", BB_SECRET, "commit-uuid-b") as never,
    );
    const body1 = await res1.json();
    const body2 = await res2.json();

    expect(res1.status).toBe(200);
    expect(res2.status).toBe(200);
    expect(body2.status).toBe("queued");
    expect(body2.deduplicated).toBe(true);
    expect(body2.scanJobId).toBe(body1.scanJobId);
    expect(mockScanJobs).toHaveLength(1);
    expect(mockAddWebhookJob).toHaveBeenCalledTimes(1);
  });

  it("returns 400 for incomplete pullrequest payload without claiming queued", async () => {
    const req = makeBitbucketRequest(
      { pullrequest: { id: 1, title: "Incomplete PR" } },
      "pullrequest:created",
    );
    const res = await POST(req as never);
    expect(res.status).toBe(400);
    expect(mockScanJobs).toHaveLength(0);
    expect(mockAddWebhookJob).not.toHaveBeenCalled();
  });

  it("routes Bitbucket PR event to DB DLQ fallback when BullMQ enqueue fails", async () => {
    mockAddWebhookJob.mockRejectedValueOnce(new Error("Redis connection refused"));
    const req = makeBitbucketRequest(
      makeBitbucketPayload(),
      "pullrequest:created",
      BB_SECRET,
      "bb-dlq-uuid-1",
    );
    const res = await POST(req as never);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("queued");
    expect(body.dlqFallback).toBe(true);
    expect(mockWebhookDlq).toHaveLength(1);
    expect(mockWebhookDlq[0].deliveryId).toBe("bitbucket:bb-dlq-uuid-1");
  });

  it("returns 503 and releases delivery lock when both BullMQ and DLQ persistence fail", async () => {
    mockAddWebhookJob.mockRejectedValueOnce(new Error("Redis down"));
    mockWebhookDlqFailOnce.value = true;
    const payload = makeBitbucketPayload();
    const res1 = await POST(
      makeBitbucketRequest(payload, "pullrequest:created", BB_SECRET, "bb-retry-uuid-1") as never,
    );
    expect(res1.status).toBe(503);
    expect(mockWebhookEvents.has("bitbucket:bb-retry-uuid-1")).toBe(false);

    // Legitimate retry with same UUID is accepted once infrastructure recovers
    const res2 = await POST(
      makeBitbucketRequest(payload, "pullrequest:created", BB_SECRET, "bb-retry-uuid-1") as never,
    );
    expect(res2.status).toBe(200);
    expect((await res2.json()).status).toBe("queued");
  });

  it("returns 200 ignored for untracked events", async () => {
    const req = makeBitbucketRequest(
      { comment: { text: "Nice PR!" } },
      "pullrequest:comment_created",
    );
    const res = await POST(req as never);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("ignored");
  });

  it("returns 400 when X-Event-Key header is missing", async () => {
    const body = JSON.stringify({ repository: { full_name: "org/repo" } });
    const req = new Request("http://localhost/api/webhooks/bitbucket", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Hub-Signature": makeSig(body),
      },
      body,
    });
    const res = await POST(req as never);
    expect(res.status).toBe(400);
  });

  it("returns 500 when BITBUCKET_WEBHOOK_SECRET is not configured", async () => {
    delete process.env.BITBUCKET_WEBHOOK_SECRET;
    const req = makeBitbucketRequest({ repository: { full_name: "org/repo" } }, "repo:push");
    const res = await POST(req as never);
    expect(res.status).toBe(500);
    process.env.BITBUCKET_WEBHOOK_SECRET = BB_SECRET;
  });

  it("returns 400 for invalid JSON payload", async () => {
    const badBody = "this-is-not-json{";
    const req = new Request("http://localhost/api/webhooks/bitbucket", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Hub-Signature": makeSig(badBody),
        "X-Event-Key": "repo:push",
      },
      body: badBody,
    });
    const res = await POST(req as never);
    expect(res.status).toBe(400);
  });

  it("returns 200 for pullrequest:fulfilled (PR merged)", async () => {
    const req = makeBitbucketRequest(
      { pullrequest: { id: 99, title: "Merged" } },
      "pullrequest:fulfilled",
    );
    const res = await POST(req as never);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("received");
  });

  describe("body size cap (WEBHOOK_MAX_BYTES, #2910)", () => {
    afterEach(() => {
      delete process.env.WEBHOOK_MAX_BYTES;
    });

    it("returns 413 from Content-Length before reading or hashing the body", async () => {
      process.env.WEBHOOK_MAX_BYTES = "64";
      const payload = JSON.stringify({ repository: { full_name: "org/repo" } });
      let readCalled = false;

      const req = {
        headers: new Headers({
          "Content-Type": "application/json",
          "Content-Length": "1024",
          "X-Hub-Signature": makeSig(payload),
          "X-Event-Key": "repo:push",
        }),
        text: async () => {
          readCalled = true;
          return payload;
        },
      };

      const res = await POST(req as never);
      expect(res.status).toBe(413);
      expect(readCalled).toBe(false);
    });

    it("cancels stream with 413 before full buffering or JSON parse when Content-Length is missing", async () => {
      process.env.WEBHOOK_MAX_BYTES = "48";
      let chunksEmitted = 0;
      let streamCancelled = false;

      const stream = new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            chunksEmitted += 1;
            if (chunksEmitted <= 8) {
              controller.enqueue(new TextEncoder().encode("{{{a".repeat(8)));
            } else {
              controller.close();
            }
          },
          cancel() {
            streamCancelled = true;
          },
        },
        { highWaterMark: 0 },
      );

      const parseSpy = vi.spyOn(JSON, "parse");
      const req = {
        headers: new Headers({
          "Content-Type": "application/json",
          "X-Hub-Signature": makeSig("dummy"),
          "X-Event-Key": "repo:push",
        }),
        body: stream,
      };

      const res = await POST(req as never);
      expect(res.status).toBe(413);
      expect(streamCancelled).toBe(true);
      expect(chunksEmitted).toBeLessThanOrEqual(2);
      expect(parseSpy).not.toHaveBeenCalledWith(expect.stringMatching(/^\{\{\{a/));
      parseSpy.mockRestore();
    });

    it("accepts a signed payload below WEBHOOK_MAX_BYTES", async () => {
      const payload = JSON.stringify({ repository: { full_name: "org/repo" } });
      process.env.WEBHOOK_MAX_BYTES = String(Buffer.byteLength(payload, "utf8") + 64);

      const req = makeBitbucketRequest({ repository: { full_name: "org/repo" } }, "repo:push");
      const res = await POST(req as never);
      expect(res.status).toBe(200);
    });
  });
});
