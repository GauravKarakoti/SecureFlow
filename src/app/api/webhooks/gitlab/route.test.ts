/**
 * Integration tests for POST /api/webhooks/gitlab (#1466, #2931).
 */

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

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

// ── Import (after mocks) ──────────────────────────────────────────────────────

import { POST } from "./route";

const GITLAB_SECRET = "my-gitlab-token-secret";

function makeGitLabMrPayload(
  overrides: { action?: string; sha?: string; iid?: number } = {},
): Record<string, unknown> {
  return {
    project: { id: 77, path_with_namespace: "acme/secureflow-api" },
    user: { username: "alice" },
    object_attributes: {
      iid: overrides.iid ?? 42,
      title: "Fix SQL injection",
      action: overrides.action ?? "open",
      source_branch: "fix/sqli",
      target_branch: "main",
      url: "https://gitlab.example.com/acme/secureflow-api/-/merge_requests/42",
      last_commit: { id: overrides.sha ?? "cafe1234abcd" },
    },
  };
}

function makeGitLabRequest(
  body: Record<string, unknown>,
  event: string,
  token: string = GITLAB_SECRET,
  eventUuid?: string,
): Request {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Gitlab-Token": token,
    "X-Gitlab-Event": event,
  };
  if (eventUuid) {
    headers["X-Gitlab-Event-UUID"] = eventUuid;
  }
  return new Request("http://localhost/api/webhooks/gitlab", {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
}

describe("POST /api/webhooks/gitlab", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    process.env.GITLAB_WEBHOOK_TOKEN = GITLAB_SECRET;
    mockScanJobs.length = 0;
    mockWebhookEvents.clear();
    mockWebhookDlq.length = 0;
    mockWebhookDeliveries.length = 0;
    mockRedisKeys.clear();
    mockWebhookDlqFailOnce.value = false;
  });

  it("returns 401 when X-Gitlab-Token header is missing", async () => {
    const req = new Request("http://localhost/api/webhooks/gitlab", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Gitlab-Event": "Push Hook",
      },
      body: JSON.stringify({ event: "push" }),
    });
    const res = await POST(req as never);
    expect(res.status).toBe(401);
  });

  it("returns 401 when X-Gitlab-Token is incorrect", async () => {
    const req = makeGitLabRequest({ event: "push" }, "Push Hook", "wrong-token");
    const res = await POST(req as never);
    expect(res.status).toBe(401);
  });

  it("returns 200 for a valid Push Hook", async () => {
    const req = makeGitLabRequest({ ref: "refs/heads/main", repository: { id: 1 } }, "Push Hook");
    const res = await POST(req as never);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("received");
  });

  it("persists ScanJob and enqueues normalized Merge Request Hook", async () => {
    const req = makeGitLabRequest(
      makeGitLabMrPayload(),
      "Merge Request Hook",
      GITLAB_SECRET,
      "gl-uuid-100",
    );
    const res = await POST(req as never);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("queued");
    expect(body.deliveryId).toBe("gitlab:gl-uuid-100");
    expect(body.scanJobId).toBe("sj-1");
    expect(mockScanJobs).toHaveLength(1);
    expect(mockScanJobs[0]).toMatchObject({
      deliveryId: "gitlab:gl-uuid-100",
      repositoryFullName: "acme/secureflow-api",
      prNumber: 42,
      headSha: "cafe1234abcd",
      commitKey: "pr:gitlab:acme/secureflow-api#42@cafe1234abcd",
      status: "PENDING",
    });
    expect(mockAddWebhookJob).toHaveBeenCalledTimes(1);
    expect(mockAddWebhookJob.mock.calls[0][0]).toMatchObject({
      event: "scm_pull_request",
      deliveryId: "gitlab:gl-uuid-100",
      scanJobId: "sj-1",
    });
  });

  it("deduplicates duplicate X-Gitlab-Event-UUID and fallback payload-hash replays", async () => {
    const payload = makeGitLabMrPayload();
    const res1 = await POST(
      makeGitLabRequest(payload, "Merge Request Hook", GITLAB_SECRET, "gl-dup-1") as never,
    );
    const res2 = await POST(
      makeGitLabRequest(payload, "Merge Request Hook", GITLAB_SECRET, "gl-dup-1") as never,
    );
    expect(res1.status).toBe(200);
    expect((await res2.json()).status).toBe("duplicate");
    expect(mockScanJobs).toHaveLength(1);

    // Identical payload replay without X-Gitlab-Event-UUID also deduplicates via SHA-256 hash
    const noUuidPayload = makeGitLabMrPayload({ iid: 43, sha: "11223344aabb" });
    const res3 = await POST(
      makeGitLabRequest(noUuidPayload, "Merge Request Hook", GITLAB_SECRET) as never,
    );
    const res4 = await POST(
      makeGitLabRequest(noUuidPayload, "Merge Request Hook", GITLAB_SECRET) as never,
    );
    expect((await res3.json()).status).toBe("queued");
    expect((await res4.json()).status).toBe("duplicate");
    expect(mockScanJobs).toHaveLength(2);
    expect(mockAddWebhookJob).toHaveBeenCalledTimes(2);
  });

  it("acknowledges closed/merged MR without queueing a scan and ignores untracked MR actions", async () => {
    const closedRes = await POST(
      makeGitLabRequest(makeGitLabMrPayload({ action: "merge" }), "Merge Request Hook") as never,
    );
    expect(closedRes.status).toBe(200);
    expect((await closedRes.json()).status).toBe("received");

    const approvedRes = await POST(
      makeGitLabRequest(makeGitLabMrPayload({ action: "approved" }), "Merge Request Hook") as never,
    );
    expect(approvedRes.status).toBe(200);
    expect((await approvedRes.json()).status).toBe("ignored");

    expect(mockScanJobs).toHaveLength(0);
    expect(mockAddWebhookJob).not.toHaveBeenCalled();
  });

  it("returns 400 when scannable Merge Request Hook omits project or head commit SHA", async () => {
    const req = makeGitLabRequest(
      { object_attributes: { action: "open", iid: 1 } },
      "Merge Request Hook",
    );
    const res = await POST(req as never);
    expect(res.status).toBe(400);
    expect(mockScanJobs).toHaveLength(0);
    expect(mockAddWebhookJob).not.toHaveBeenCalled();
  });

  it("routes GitLab MR event to DB DLQ fallback when BullMQ fails and returns 503 when both fail", async () => {
    mockAddWebhookJob.mockRejectedValueOnce(new Error("Redis timeout"));
    const dlqRes = await POST(
      makeGitLabRequest(
        makeGitLabMrPayload(),
        "Merge Request Hook",
        GITLAB_SECRET,
        "gl-dlq-uuid-1",
      ) as never,
    );
    expect(dlqRes.status).toBe(200);
    const dlqBody = await dlqRes.json();
    expect(dlqBody.status).toBe("queued");
    expect(dlqBody.dlqFallback).toBe(true);
    expect(mockWebhookDlq).toHaveLength(1);

    mockAddWebhookJob.mockRejectedValueOnce(new Error("Redis down"));
    mockWebhookDlqFailOnce.value = true;
    const failRes = await POST(
      makeGitLabRequest(
        makeGitLabMrPayload({ iid: 99, sha: "001122334455" }),
        "Merge Request Hook",
        GITLAB_SECRET,
        "gl-fail-uuid-1",
      ) as never,
    );
    expect(failRes.status).toBe(503);
    expect(mockWebhookEvents.has("gitlab:gl-fail-uuid-1")).toBe(false);
  });

  it("returns 200 ignored for untracked events", async () => {
    const req = makeGitLabRequest({ action: "open" }, "Note Hook");
    const res = await POST(req as never);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("ignored");
  });

  it("returns 400 when X-Gitlab-Event header is missing", async () => {
    const req = new Request("http://localhost/api/webhooks/gitlab", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Gitlab-Token": GITLAB_SECRET,
      },
      body: JSON.stringify({ event: "push" }),
    });
    const res = await POST(req as never);
    expect(res.status).toBe(400);
  });

  it("returns 500 when GITLAB_WEBHOOK_TOKEN is not configured", async () => {
    delete process.env.GITLAB_WEBHOOK_TOKEN;
    const req = makeGitLabRequest({ event: "push" }, "Push Hook");
    const res = await POST(req as never);
    expect(res.status).toBe(500);
    process.env.GITLAB_WEBHOOK_TOKEN = GITLAB_SECRET;
  });

  it("returns 400 for invalid JSON body", async () => {
    const req = new Request("http://localhost/api/webhooks/gitlab", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Gitlab-Token": GITLAB_SECRET,
        "X-Gitlab-Event": "Push Hook",
      },
      body: "not-valid-json{{",
    });
    const res = await POST(req as never);
    expect(res.status).toBe(400);
  });

  it("returns 200 for Pipeline Hook", async () => {
    const req = makeGitLabRequest(
      { object_attributes: { status: "success", id: 123 } },
      "Pipeline Hook",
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

    it("returns 413 from Content-Length before reading the body", async () => {
      process.env.WEBHOOK_MAX_BYTES = "64";
      let readCalled = false;

      const req = {
        headers: new Headers({
          "Content-Type": "application/json",
          "Content-Length": "4096",
          "X-Gitlab-Token": GITLAB_SECRET,
          "X-Gitlab-Event": "Push Hook",
        }),
        text: async () => {
          readCalled = true;
          return "{}";
        },
      };

      const res = await POST(req as never);
      expect(res.status).toBe(413);
      expect(readCalled).toBe(false);
    });

    it("cancels stream with 413 without buffering remaining chunks when Content-Length is missing", async () => {
      process.env.WEBHOOK_MAX_BYTES = "48";
      let chunksEmitted = 0;
      let streamCancelled = false;

      const stream = new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            chunksEmitted += 1;
            if (chunksEmitted <= 8) {
              controller.enqueue(new TextEncoder().encode("{{{z".repeat(8)));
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
          "X-Gitlab-Token": GITLAB_SECRET,
          "X-Gitlab-Event": "Push Hook",
        }),
        body: stream,
      };

      const res = await POST(req as never);
      expect(res.status).toBe(413);
      expect(streamCancelled).toBe(true);
      expect(chunksEmitted).toBeLessThanOrEqual(2);
      expect(parseSpy).not.toHaveBeenCalledWith(expect.stringMatching(/^\{\{\{z/));
      parseSpy.mockRestore();
    });

    it("accepts a payload below WEBHOOK_MAX_BYTES when Content-Length is missing", async () => {
      const payload = JSON.stringify({ ref: "refs/heads/main", repository: { id: 1 } });
      process.env.WEBHOOK_MAX_BYTES = String(Buffer.byteLength(payload, "utf8") + 64);

      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(payload));
          controller.close();
        },
      });

      const req = {
        headers: new Headers({
          "Content-Type": "application/json",
          "X-Gitlab-Token": GITLAB_SECRET,
          "X-Gitlab-Event": "Push Hook",
        }),
        body: stream,
      };

      const res = await POST(req as never);
      expect(res.status).toBe(200);
    });
  });
});
