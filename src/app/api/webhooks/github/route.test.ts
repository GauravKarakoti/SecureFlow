import { describe, it, expect, vi, beforeEach } from "vitest";
import { createHmac } from "crypto";
import { Octokit } from "octokit";

// ---- Mocks (factories must not reference outer variables — they are hoisted) ----

const {
  mockEnqueueSbomScan,
  mockPrismaRepo,
  mockPrismaPR,
  mockOctokitListFiles,
  mockOctokitGetContent,
  mockGetInstallationOctokit,
  mockRedisSet,
  mockRedisDel,
  mockPrismaWebhookEvent,
  mockPrismaWebhookDlq,
} = vi.hoisted(() => ({
  mockEnqueueSbomScan: vi.fn(),
  mockPrismaRepo: { findUnique: vi.fn() },
  mockPrismaPR: { upsert: vi.fn() },
  mockOctokitListFiles: vi.fn(),
  mockOctokitGetContent: vi.fn(),
  mockGetInstallationOctokit: vi.fn(),
  mockRedisSet: vi.fn(),
  mockRedisDel: vi.fn(),
  mockPrismaWebhookEvent: {
    create: vi.fn().mockResolvedValue({ id: "we-1" }),
    deleteMany: vi.fn().mockResolvedValue({ count: 1 }),
  },
  mockPrismaWebhookDlq: {
    create: vi.fn().mockResolvedValue({ id: "dlq-1" }),
  },
}));

const logWarnMock = vi.hoisted(() => vi.fn());
const logInfoMock = vi.hoisted(() => vi.fn());

vi.mock("@/lib/logger", () => {
  const logger = {
    warn: (...args: unknown[]) => logWarnMock(...args),
    info: (...args: unknown[]) => logInfoMock(...args),
    error: vi.fn(),
    debug: vi.fn(),
    child: () => logger,
  };
  return { logger, createLogger: () => logger };
});

vi.mock("@/lib/redis", () => ({
  redis: {
    set: mockRedisSet,
    del: mockRedisDel,
  },
}));

vi.mock("@/lib/queue/sbomQueue", () => ({
  enqueueSbomScan: mockEnqueueSbomScan,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    repository: mockPrismaRepo,
    pullRequest: mockPrismaPR,
    webhookEvent: mockPrismaWebhookEvent,
    webhookDlq: mockPrismaWebhookDlq,
  },
}));

vi.mock("octokit", () => {
  return {
    Octokit: class MockOctokit {
      static plugin() {
        return this;
      }
      // GitHub's page walk: request pages until one comes back short.
      paginate = {
        iterator: async function* (
          route: (params: Record<string, unknown>) => Promise<{ data: unknown[] }>,
          params: Record<string, unknown>,
        ) {
          const perPage = (params.per_page as number | undefined) ?? 30;
          for (let page = 1; ; page++) {
            const response = await route({ ...params, page });
            yield response;
            if (response.data.length < perPage) return;
          }
        },
      };
      rest = {
        pulls: {
          listFiles: mockOctokitListFiles,
        },
        repos: {
          getContent: mockOctokitGetContent,
        },
      };
    },
    // handlePullRequestSynchronize authenticates as the App installation that
    // sent the delivery, so the client it uses comes from here.
    App: class MockApp {
      getInstallationOctokit = mockGetInstallationOctokit;
    },
  };
});

vi.mock("@/lib/queue/webhookQueue", () => ({ addWebhookJob: vi.fn(async () => {}) }));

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
          return {
            status: e.statusCode || 500,
            json: async () => ({ error: e.message }),
          };
        }
      },
    AppError,
  };
});

vi.mock("next/server", () => {
  class MockNextResponse {
    status: number;
    headers: Headers;
    _data: unknown;
    constructor(body?: unknown, init?: { status?: number; headers?: HeadersInit }) {
      this.status = init?.status ?? 200;
      this.headers = new Headers(init?.headers);
      this._data = body;
    }
    static json(data: unknown, init?: { status?: number; headers?: HeadersInit }) {
      const res = new MockNextResponse(data, init);
      (res as any).json = async () => data;
      return res;
    }
  }
  return {
    NextRequest: class MockNextRequest {},
    NextResponse: MockNextResponse,
  };
});

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: <T extends (...args: unknown[]) => unknown>(handler: T): T => handler,
  TIERS: {
    WEBHOOK: { limit: 60, windowSeconds: 60, fallbackStrategy: "fail-closed", timeoutMs: 1000 },
  },
}));

vi.mock("@/lib/middleware/rateLimit", () => ({
  withRateLimit: <T extends (...args: unknown[]) => unknown>(handler: T): T => handler,
}));

// ---- Imports (after mocks) ----

import * as webhookRoute from "@/app/api/webhooks/github/route";
const { POST, handlePullRequestSynchronize, validateWebhookSignature } = webhookRoute;
import { addWebhookJob } from "@/lib/queue/webhookQueue";
import {
  recordWebhookSecretRotation,
  resetInMemoryWebhookSecretStore,
} from "@/lib/github/webhook-secret-store";
import { resetPrRescanMemoryRateLimit } from "@/lib/github/rescan-command";

// ---- Helpers ----

const SECRET = "test-webhook-secret";

function sign(body: string) {
  return "sha256=" + createHmac("sha256", SECRET).update(body).digest("hex");
}

function makeRequest(
  body: string,
  overrides: Record<string, string | null> = {},
  event = "pull_request",
) {
  const headers: Record<string, string | null> = {
    "x-hub-signature-256": sign(body),
    "x-github-event": event,
    "x-github-delivery": "delivery-" + Math.random().toString(36).slice(2),
    "content-type": "application/json",
    ...overrides,
  };
  const streamChunks = [body];
  let chunkIndex = 0;
  return {
    headers: {
      get: (k: string) => {
        const lower = k.toLowerCase();
        for (const [key, value] of Object.entries(headers)) {
          if (key.toLowerCase() === lower) {
            return value;
          }
        }
        return null;
      },
      has: (k: string) => {
        const lower = k.toLowerCase();
        for (const [key, value] of Object.entries(headers)) {
          if (key.toLowerCase() === lower && value !== null && value !== undefined) {
            return true;
          }
        }
        return false;
      },
    },
    text: vi.fn(async () => body),
    json: vi.fn(async () => JSON.parse(body)),
    body: {
      getReader: vi.fn(() => ({
        read: async () => {
          if (chunkIndex >= streamChunks.length) return { done: true, value: undefined };
          const chunk = new TextEncoder().encode(streamChunks[chunkIndex++]);
          return { done: false, value: chunk };
        },
        releaseLock: vi.fn(),
      })),
    },
  } as any;
}

const minimalPRPayload = JSON.stringify({
  action: "opened",
  pull_request: { id: 1, number: 1, head: { sha: "abc" }, user: { login: "dev" } },
  repository: { id: 42, full_name: "org/repo" },
  installation: { id: 99 },
  sender: { id: 7 },
});

// ---- Tests ----

describe("GitHub webhook route", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetInMemoryWebhookSecretStore();
    resetPrRescanMemoryRateLimit();
    process.env.GITHUB_WEBHOOK_SECRET = SECRET;
    delete process.env.GITHUB_WEBHOOK_MAX_BYTES;
    mockRedisSet.mockResolvedValue("OK");
    mockRedisDel.mockResolvedValue(1);
    mockPrismaWebhookEvent.create.mockResolvedValue({ id: "we-1" });
    mockPrismaWebhookEvent.deleteMany.mockResolvedValue({ count: 1 });
    mockPrismaWebhookDlq.create.mockResolvedValue({ id: "dlq-1" });
  });

  describe("signature verification (x-hub-signature-256)", () => {
    it("processes a webhook when the signature is valid", async () => {
      const req = makeRequest(minimalPRPayload);
      const res = await POST(req);
      expect(res.status).toBe(202);
      expect(await res.json()).toMatchObject({ status: "queued" });
      expect(addWebhookJob).toHaveBeenCalledOnce();
      expect(req.json).not.toHaveBeenCalled();
    });

    it("returns 401 Unauthorized when the signature header is omitted completely (null)", async () => {
      const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": null });
      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "Missing or invalid x-hub-signature-256 header" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 401 Unauthorized when the signature header is empty string", async () => {
      const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": "" });
      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "Missing or invalid x-hub-signature-256 header" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 401 Unauthorized when the signature header format is malformed (missing sha256= prefix)", async () => {
      const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": "0".repeat(64) });
      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "Missing or invalid x-hub-signature-256 header" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 401 Unauthorized when the signature header uses an unsupported prefix (e.g. md5= or sha1=)", async () => {
      const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": "md5=1234567890abcdef" });
      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "Missing or invalid x-hub-signature-256 header" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 401 Unauthorized when the signature header contains non-hex characters", async () => {
      const req = makeRequest(minimalPRPayload, {
        "x-hub-signature-256": "sha256=" + "z".repeat(64),
      });
      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "Missing or invalid x-hub-signature-256 header" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 401 Unauthorized when the signature header length is invalid", async () => {
      const tooShort = makeRequest(minimalPRPayload, { "x-hub-signature-256": "sha256=12345" });
      const resShort = await POST(tooShort);
      expect(resShort.status).toBe(401);
      expect(await resShort.json()).toEqual({
        error: "Missing or invalid x-hub-signature-256 header",
      });

      const tooLong = makeRequest(minimalPRPayload, {
        "x-hub-signature-256": "sha256=" + "a".repeat(65),
      });
      const resLong = await POST(tooLong);
      expect(resLong.status).toBe(401);
      expect(await resLong.json()).toEqual({
        error: "Missing or invalid x-hub-signature-256 header",
      });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 401 Unauthorized when the signature was computed with a different secret", async () => {
      const wrongSecretSignature =
        "sha256=" + createHmac("sha256", "wrong-secret").update(minimalPRPayload).digest("hex");
      const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": wrongSecretSignature });
      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "Invalid GitHub webhook signature" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 401 Unauthorized when the signature HMAC digest does not match the payload", async () => {
      const wrongSignature = "sha256=" + "0".repeat(64);
      const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": wrongSignature });
      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "Invalid GitHub webhook signature" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 401 Unauthorized when a valid signature is provided for a modified payload", async () => {
      const originalPayload = JSON.stringify({ action: "opened", pr: 1 });
      const validSig = sign(originalPayload);
      const tamperedPayload = JSON.stringify({ action: "opened", pr: 2 });

      const req = makeRequest(tamperedPayload, { "x-hub-signature-256": validSig });
      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "Invalid GitHub webhook signature" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 401 Unauthorized when payload has a single character difference", async () => {
      const validSig = sign(minimalPRPayload);
      const modifiedPayload = minimalPRPayload + " ";

      const req = makeRequest(modifiedPayload, { "x-hub-signature-256": validSig });
      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "Invalid GitHub webhook signature" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("verifies signature strictly before parsing payload (malformed JSON with bad signature fails as 401, not 400)", async () => {
      const malformedBody = "{invalid-json";
      const badSig = "sha256=" + "0".repeat(64);

      const req = makeRequest(malformedBody, { "x-hub-signature-256": badSig });
      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "Invalid GitHub webhook signature" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("accepts delivery signed with previous secret when rotation occurred and within grace period", async () => {
      const oldSecret = "old-secret-before-rotation";
      const newSecret = "new-secret-after-rotation";
      process.env.GITHUB_WEBHOOK_SECRET = newSecret;
      await recordWebhookSecretRotation(newSecret, oldSecret);

      const oldSignature =
        "sha256=" + createHmac("sha256", oldSecret).update(minimalPRPayload).digest("hex");
      const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": oldSignature });
      const res = await POST(req);

      expect(res.status).toBe(202);
      expect(await res.json()).toMatchObject({ status: "queued" });
      expect(addWebhookJob).toHaveBeenCalledOnce();
    });

    it("verifies comma/newline multi-secret ring in GITHUB_WEBHOOK_SECRET, logs match without leaking secrets, and rejects invalid signatures (#2504)", async () => {
      const currentSecret = "rotated-primary-secret-value";
      const previousSecret = "rotated-previous-secret-value";
      const olderSecret = "rotated-older-secret-value";
      process.env.GITHUB_WEBHOOK_SECRET = `${currentSecret}\n${previousSecret},${olderSecret}`;

      // 1. Current secret verifies and logs matchedSecret="current" without leaking secrets
      const currentSig =
        "sha256=" + createHmac("sha256", currentSecret).update(minimalPRPayload).digest("hex");
      const currentRes = await POST(
        makeRequest(minimalPRPayload, {
          "x-hub-signature-256": currentSig,
          "x-github-delivery": "delivery-current-2504",
        }),
      );
      expect(currentRes.status).toBe(202);
      expect(logInfoMock).toHaveBeenCalledWith(
        "GitHub webhook signature verified using current secret",
        expect.objectContaining({
          deliveryId: "delivery-current-2504",
          matchedSecret: "current",
        }),
      );

      // 2. Previous/older secret in ring verifies and logs warning without leaking secret values
      const olderSig =
        "sha256=" + createHmac("sha256", olderSecret).update(minimalPRPayload).digest("hex");
      const prevRes = await POST(
        makeRequest(minimalPRPayload, {
          "x-hub-signature-256": olderSig,
          "x-github-delivery": "delivery-previous-2504",
        }),
      );
      expect(prevRes.status).toBe(202);
      expect(logWarnMock).toHaveBeenCalledWith(
        "GitHub webhook signature verified using previous secret",
        expect.objectContaining({
          deliveryId: "delivery-previous-2504",
          matchedSecret: "previous",
        }),
      );

      const allLoggedText = JSON.stringify([...logInfoMock.mock.calls, ...logWarnMock.mock.calls]);
      expect(allLoggedText).not.toContain(currentSecret);
      expect(allLoggedText).not.toContain(previousSecret);
      expect(allLoggedText).not.toContain(olderSecret);

      // 3. Invalid signature signed with an unrelated secret is still rejected with 401
      const badSig =
        "sha256=" + createHmac("sha256", "unknown-secret").update(minimalPRPayload).digest("hex");
      const badRes = await POST(
        makeRequest(minimalPRPayload, {
          "x-hub-signature-256": badSig,
          "x-github-delivery": "delivery-bad-2504",
        }),
      );
      expect(badRes.status).toBe(401);
      expect(addWebhookJob).toHaveBeenCalledTimes(2);
    });

    it("accepts delivery signed with previous secret when comma-separated in GITHUB_WEBHOOK_SECRET", async () => {
      const oldSecret = "old-pinned-secret";
      const newSecret = "new-pinned-secret";
      process.env.GITHUB_WEBHOOK_SECRET = `${newSecret},${oldSecret}`;

      const oldSignature =
        "sha256=" + createHmac("sha256", oldSecret).update(minimalPRPayload).digest("hex");
      const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": oldSignature });
      const res = await POST(req);

      expect(res.status).toBe(202);
      expect(await res.json()).toMatchObject({ status: "queued" });
      expect(addWebhookJob).toHaveBeenCalledOnce();
    });

    it("rejects delivery with 401 when previous secret has expired", async () => {
      vi.useFakeTimers();
      try {
        const oldSecret = "expired-old-secret";
        const newSecret = "current-active-secret";
        process.env.GITHUB_WEBHOOK_SECRET = newSecret;
        await recordWebhookSecretRotation(newSecret, oldSecret, null, 10); // 10s grace period

        // Advance 15 seconds past grace period
        vi.advanceTimersByTime(15 * 1000);

        const oldSignature =
          "sha256=" + createHmac("sha256", oldSecret).update(minimalPRPayload).digest("hex");
        const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": oldSignature });
        const res = await POST(req);

        expect(res.status).toBe(401);
        expect(await res.json()).toEqual({ error: "Invalid GitHub webhook signature" });
        expect(addWebhookJob).not.toHaveBeenCalled();
      } finally {
        vi.useRealTimers();
      }
    });

    it("logs a security warning when signature is missing or mismatched (#1231)", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});

      // 1. Missing signature header
      const reqMissing = makeRequest(minimalPRPayload, { "x-hub-signature-256": null });
      const resMissing = await POST(reqMissing);
      expect(resMissing.status).toBe(401);
      expect(warnSpy).toHaveBeenCalledWith(
        expect.stringContaining("[SECURITY_WARNING] GitHub webhook rejected: Missing or invalid"),
      );

      warnSpy.mockClear();

      // 2. Mismatched signature
      const reqInvalid = makeRequest(minimalPRPayload, {
        "x-hub-signature-256": "sha256=" + "0".repeat(64),
      });
      const resInvalid = await POST(reqInvalid);
      expect(resInvalid.status).toBe(401);
      expect(warnSpy).toHaveBeenCalledWith(
        expect.stringContaining("[SECURITY_WARNING] GitHub webhook rejected: Invalid signature"),
      );

      warnSpy.mockRestore();
    });

    it("validates signatures using validateWebhookSignature helper with crypto.timingSafeEqual (#1231)", () => {
      const payload = JSON.stringify({ action: "ping" });
      const validSig = sign(payload);
      expect(validateWebhookSignature(payload, SECRET, validSig)).toBe(true);

      const invalidSig = "sha256=" + "f".repeat(64);
      expect(validateWebhookSignature(payload, SECRET, invalidSig)).toBe(false);
      expect(validateWebhookSignature(payload, SECRET, null)).toBe(false);
      expect(validateWebhookSignature(payload, SECRET, "md5=123")).toBe(false);
    });

    it("verifies before dispatching on the event type (#562)", async () => {
      // The old route filtered on x-github-event first, so an unauthenticated
      // caller sending `x-github-event: push` got a 200 "Event not tracked" --
      // an oracle distinguishing "endpoint exists" from "signature rejected",
      // and a free unauthenticated 200 responder.
      const req = makeRequest(
        minimalPRPayload,
        { "x-hub-signature-256": "sha256=" + "0".repeat(64) },
        "push",
      );
      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("reads raw text and never calls req.json() before or during signature verification", async () => {
      const req = makeRequest(minimalPRPayload);
      await POST(req);
      expect(req.body.getReader).toHaveBeenCalled();
      expect(req.text).not.toHaveBeenCalled();
      expect(req.json).not.toHaveBeenCalled();
    });

    it("falls back to req.text() when req.body stream is unavailable", async () => {
      const req = makeRequest(minimalPRPayload);
      delete req.body;
      await POST(req);
      expect(req.text).toHaveBeenCalled();
      expect(req.json).not.toHaveBeenCalled();
    });
  });

  describe("delivery identity (#562)", () => {
    it("returns 400 when x-github-delivery is missing", async () => {
      // The worker guards its idempotency check on this value being truthy, so
      // forwarding null silently disabled duplicate detection -- and with
      // attempts: 3, a late failure re-ran the whole scan on every retry.
      const req = makeRequest(minimalPRPayload, { "x-github-delivery": null });
      const res = await POST(req);
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: "Missing or invalid x-github-delivery header" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 400 for a delivery id containing characters that cannot be a job id", async () => {
      const req = makeRequest(minimalPRPayload, { "x-github-delivery": "abc/../../etc" });
      const res = await POST(req);
      expect(res.status).toBe(400);
    });

    it("enqueues with a deterministic job id so a replay collapses in the queue", async () => {
      const req = makeRequest(minimalPRPayload, { "x-github-delivery": "delivery-xyz" });
      await POST(req);

      expect(addWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({ deliveryId: "delivery-xyz", event: "pull_request" }),
        { jobId: "delivery-delivery-xyz", replaceFailed: true },
      );
    });

    it("lets a redelivery replace a failed job for the same delivery instead of being deduped away", async () => {
      // GitHub's "Redeliver" reuses the delivery id. The failed job from the first
      // attempt still owns `delivery-<id>`, so without `replaceFailed` BullMQ would
      // hand that dead job back, the route would answer 202, and nothing would run.
      const req = makeRequest(minimalPRPayload, { "x-github-delivery": "delivery-retry-1" });
      const res = await POST(req);

      expect(res.status).toBe(202);
      const [, options] = vi.mocked(addWebhookJob).mock.calls[0];
      expect(options).toMatchObject({ jobId: "delivery-delivery-retry-1", replaceFailed: true });
    });
  });

  describe("webhook deduplication (X-GitHub-Delivery) (#1534)", () => {
    it("records delivery in Redis with 24-hour TTL and enqueues job on first arrival", async () => {
      const deliveryId = "delivery-first-time-1";
      const req = makeRequest(minimalPRPayload, { "x-github-delivery": deliveryId });

      const res = await POST(req);
      expect(res.status).toBe(202);
      expect(await res.json()).toMatchObject({ status: "queued", deliveryId });

      expect(mockRedisSet).toHaveBeenCalledWith(
        `webhook:delivery:${deliveryId}`,
        "1",
        "EX",
        86_400,
        "NX",
      );
      expect(addWebhookJob).toHaveBeenCalledOnce();
    });

    it("returns 200 quickly and ignores repeat delivery with the same X-GitHub-Delivery without enqueuing a second scan", async () => {
      const deliveryId = "delivery-duplicate-replay";
      const req1 = makeRequest(minimalPRPayload, { "x-github-delivery": deliveryId });
      const req2 = makeRequest(minimalPRPayload, { "x-github-delivery": deliveryId });

      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});

      // First delivery: Redis records successfully
      mockRedisSet.mockResolvedValueOnce("OK");
      const res1 = await POST(req1);
      expect(res1.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledTimes(1);

      // Repeat delivery: Redis atomic NX returns null (already exists)
      mockRedisSet.mockResolvedValueOnce(null);
      const res2 = await POST(req2);
      expect(res2.status).toBe(200);
      expect(await res2.json()).toEqual({
        status: "duplicate",
        message: "Duplicate webhook delivery ignored",
        deliveryId,
      });

      // No second scan was enqueued
      expect(addWebhookJob).toHaveBeenCalledTimes(1);
      expect(warnSpy).toHaveBeenCalledWith(
        expect.stringContaining(
          `[WEBHOOK_DEDUPE] Duplicate GitHub webhook delivery ignored: ${deliveryId}`,
        ),
      );

      warnSpy.mockRestore();
    });

    it("scans and enqueues both deliveries when different delivery IDs are sent for the same PR", async () => {
      const req1 = makeRequest(minimalPRPayload, { "x-github-delivery": "delivery-pr-event-1" });
      const req2 = makeRequest(minimalPRPayload, { "x-github-delivery": "delivery-pr-event-2" });

      mockRedisSet.mockResolvedValue("OK");

      const res1 = await POST(req1);
      expect(res1.status).toBe(202);

      const res2 = await POST(req2);
      expect(res2.status).toBe(202);

      expect(addWebhookJob).toHaveBeenCalledTimes(2);
      expect(mockRedisSet).toHaveBeenCalledTimes(2);
      expect(mockRedisSet).toHaveBeenNthCalledWith(
        1,
        "webhook:delivery:delivery-pr-event-1",
        "1",
        "EX",
        86_400,
        "NX",
      );
      expect(mockRedisSet).toHaveBeenNthCalledWith(
        2,
        "webhook:delivery:delivery-pr-event-2",
        "1",
        "EX",
        86_400,
        "NX",
      );
    });

    it("processes normally (fail-open) and enqueues job when Redis is unavailable or throws", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      mockRedisSet.mockRejectedValueOnce(new Error("Redis connection timed out"));

      const deliveryId = "delivery-redis-down";
      const req = makeRequest(minimalPRPayload, { "x-github-delivery": deliveryId });

      const res = await POST(req);
      expect(res.status).toBe(202);
      expect(await res.json()).toMatchObject({ status: "queued", deliveryId });
      expect(addWebhookJob).toHaveBeenCalledOnce();

      expect(logWarnMock).toHaveBeenCalledWith(
        expect.stringContaining("[WEBHOOK_DEDUPE] Redis error checking delivery"),
        expect.objectContaining({ deliveryId, error: expect.any(Error) }),
      );
    });

    it("does not record delivery in Redis if signature verification fails", async () => {
      const deliveryId = "delivery-unauthenticated";
      const req = makeRequest(minimalPRPayload, {
        "x-github-delivery": deliveryId,
        "x-hub-signature-256": "sha256=" + "0".repeat(64),
      });

      const res = await POST(req);
      expect(res.status).toBe(401);
      expect(mockRedisSet).not.toHaveBeenCalled();
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("deduplicates using database unique constraint (P2002) even when Redis misses (#2354)", async () => {
      mockRedisSet.mockRejectedValueOnce(new Error("Redis unavailable"));
      mockPrismaWebhookEvent.create.mockRejectedValueOnce(
        Object.assign(new Error("Unique constraint failed on deliveryId"), { code: "P2002" }),
      );

      const req = makeRequest(minimalPRPayload, { "x-github-delivery": "delivery-db-dup-1" });
      const res = await POST(req);
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        status: "duplicate",
        message: "Duplicate webhook delivery ignored",
        deliveryId: "delivery-db-dup-1",
      });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("releases delivery claim if enqueue and DLQ persistence both fail so retries are not blocked (#2354)", async () => {
      vi.spyOn(console, "error").mockImplementation(() => {});
      vi.mocked(addWebhookJob).mockRejectedValueOnce(new Error("Redis queue down"));
      mockPrismaWebhookDlq.create.mockRejectedValueOnce(new Error("DB write down"));

      const req = makeRequest(minimalPRPayload, { "x-github-delivery": "delivery-enqueue-fail" });
      await POST(req);

      expect(mockRedisDel).toHaveBeenCalledWith("webhook:delivery:delivery-enqueue-fail");
      expect(mockPrismaWebhookEvent.deleteMany).toHaveBeenCalledWith({
        where: { deliveryId: "delivery-enqueue-fail", processedAt: null },
      });
    });

    it("stores processed delivery ID once and short-circuits redelivered events with 200 without creating a second scan (#2498)", async () => {
      const seenDeliveryIds = new Set<string>();
      mockRedisSet.mockRejectedValue(new Error("Redis disabled"));
      mockPrismaWebhookEvent.create.mockImplementation(async (args: any) => {
        const id = args?.data?.deliveryId;
        if (seenDeliveryIds.has(id)) {
          throw Object.assign(new Error("Unique constraint failed on deliveryId"), {
            code: "P2002",
          });
        }
        seenDeliveryIds.add(id);
        return { id: "we-persisted", deliveryId: id };
      });

      const firstRes = await POST(
        makeRequest(minimalPRPayload, { "x-github-delivery": "delivery-idempotent-2498" }),
      );
      expect(firstRes.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledTimes(1);
      expect(seenDeliveryIds.has("delivery-idempotent-2498")).toBe(true);

      const redeliveryRes = await POST(
        makeRequest(minimalPRPayload, { "x-github-delivery": "delivery-idempotent-2498" }),
      );
      expect(redeliveryRes.status).toBe(200);
      expect(await redeliveryRes.json()).toEqual({
        status: "duplicate",
        message: "Duplicate webhook delivery ignored",
        deliveryId: "delivery-idempotent-2498",
      });
      expect(addWebhookJob).toHaveBeenCalledTimes(1);
    });
  });

  describe("payload parsing (#562)", () => {
    it("returns 400, not 500, for a verified body that is not valid JSON", async () => {
      // A bare SyntaxError carries no statusCode, so the error handler used to
      // return 500 -- which GitHub treats as retryable, re-delivering a payload
      // that can never succeed.
      const body = "{not json";
      const req = makeRequest(body, { "x-hub-signature-256": sign(body) });
      const res = await POST(req);
      expect(res.status).toBe(400);
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 400 for valid JSON that is not an object", async () => {
      const body = "[]";
      const req = makeRequest(body, { "x-hub-signature-256": sign(body) });
      const res = await POST(req);
      expect(res.status).toBe(400);
    });
  });

  describe("body size limit (#562)", () => {
    it("returns 413 from Content-Length before the body is read", async () => {
      process.env.GITHUB_WEBHOOK_MAX_BYTES = "16";
      let readCount = 0;
      const req = makeRequest(minimalPRPayload, { "content-length": "999999" });
      const original = req.text;
      req.text = async () => {
        readCount += 1;
        return original();
      };

      const res = await POST(req);

      expect(res.status).toBe(413);
      expect(readCount).toBe(0);
    });

    it("returns 413 when Content-Length lied about being small", async () => {
      // Content-Length is attacker-supplied, so the real byte length is
      // re-checked after reading.
      process.env.GITHUB_WEBHOOK_MAX_BYTES = "16";
      const req = makeRequest(minimalPRPayload, { "content-length": "1" });
      const res = await POST(req);
      expect(res.status).toBe(413);
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("accepts a normal payload under the default cap", async () => {
      const req = makeRequest(minimalPRPayload);
      const res = await POST(req);
      expect(res.status).toBe(202);
    });

    it("returns 413 when Content-Length lied and req.body is unavailable", async () => {
      process.env.GITHUB_WEBHOOK_MAX_BYTES = "16";
      const req = makeRequest(minimalPRPayload, { "content-length": "1" });
      delete req.body;
      const res = await POST(req);
      expect(res.status).toBe(413);
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("cancels stream and returns 413 without buffering remaining chunks or parsing JSON when Content-Length is missing (#2910)", async () => {
      process.env.GITHUB_WEBHOOK_MAX_BYTES = "32";
      let chunksEmitted = 0;
      let streamCancelled = false;

      const stream = new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            chunksEmitted += 1;
            if (chunksEmitted <= 10) {
              controller.enqueue(new TextEncoder().encode("{{{x".repeat(5)));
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

      const sigSpy = vi.spyOn(
        await import("@/lib/github/webhook-verification"),
        "verifyWebhookSignatureWithRotation",
      );
      const parseSpy = vi.spyOn(JSON, "parse");
      const req = {
        headers: new Headers({
          "x-github-delivery": "delivery-stream-oversize",
          "x-github-event": "pull_request",
          "x-hub-signature-256": sign("placeholder"),
        }),
        body: stream,
      } as unknown as Parameters<typeof POST>[0];

      const res = await POST(req);
      expect(res.status).toBe(413);
      expect(streamCancelled).toBe(true);
      expect(chunksEmitted).toBeLessThanOrEqual(2);
      expect(sigSpy).not.toHaveBeenCalled();
      expect(parseSpy).not.toHaveBeenCalledWith(expect.stringMatching(/^\{\{\{x/));
      expect(addWebhookJob).not.toHaveBeenCalled();
      sigSpy.mockRestore();
      parseSpy.mockRestore();
    });

    it("accepts a chunked payload below GITHUB_WEBHOOK_MAX_BYTES when Content-Length is missing (#2910)", async () => {
      const payload = minimalPRPayload;
      process.env.GITHUB_WEBHOOK_MAX_BYTES = String(Buffer.byteLength(payload, "utf8") + 128);
      const midpoint = Math.floor(payload.length / 2);

      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(payload.slice(0, midpoint)));
          controller.enqueue(new TextEncoder().encode(payload.slice(midpoint)));
          controller.close();
        },
      });

      const req = {
        headers: new Headers({
          "x-github-delivery": "delivery-chunked-valid",
          "x-github-event": "pull_request",
          "x-hub-signature-256": sign(payload),
        }),
        body: stream,
      } as unknown as Parameters<typeof POST>[0];

      const res = await POST(req);
      expect(res.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledOnce();
    });
  });

  describe("event dispatch", () => {
    it("returns 202 and queues the job for a valid pull_request event", async () => {
      const req = makeRequest(minimalPRPayload);
      const res = await POST(req);
      expect(res.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledOnce();
    });

    it("returns 200 but does NOT queue for an untracked event type", async () => {
      const req = makeRequest(minimalPRPayload, {}, "issues");
      const res = await POST(req);
      expect(res.status).toBe(200);
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 202 and queues a push event targeting the default branch (#2167)", async () => {
      const pushPayload = JSON.stringify({
        ref: "refs/heads/main",
        before: "1111111111111111111111111111111111111111",
        after: "2222222222222222222222222222222222222222",
        deleted: false,
        repository: {
          id: 42,
          name: "repo",
          full_name: "acme/repo",
          default_branch: "main",
        },
        installation: { id: 99 },
      });
      const req = makeRequest(pushPayload, {}, "push");
      const res = await POST(req);
      expect(res.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledOnce();
    });

    it("returns 200 and ignores push events on non-default branches or branch deletions (#2167)", async () => {
      const featurePush = JSON.stringify({
        ref: "refs/heads/feature/x",
        before: "1111111111111111111111111111111111111111",
        after: "2222222222222222222222222222222222222222",
        repository: {
          id: 42,
          name: "repo",
          full_name: "acme/repo",
          default_branch: "main",
        },
      });
      const resFeature = await POST(makeRequest(featurePush, {}, "push"));
      expect(resFeature.status).toBe(200);

      const deletedPush = JSON.stringify({
        ref: "refs/heads/main",
        before: "1111111111111111111111111111111111111111",
        after: "0000000000000000000000000000000000000000",
        deleted: true,
        repository: { id: 42, name: "repo", full_name: "acme/repo", default_branch: "main" },
      });
      const resDeleted = await POST(makeRequest(deletedPush, {}, "push"));
      expect(resDeleted.status).toBe(200);

      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("answers ping only after verifying the signature (#562)", async () => {
      // ping is GitHub's first delivery when a webhook is registered. Answering
      // it before verification meant a webhook configured with the wrong secret
      // still looked healthy in the GitHub UI.
      const req = makeRequest(minimalPRPayload, {}, "ping");
      const res = await POST(req);
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({ status: "pong" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("rejects an unsigned ping", async () => {
      const req = makeRequest(
        minimalPRPayload,
        { "x-hub-signature-256": "sha256=" + "0".repeat(64) },
        "ping",
      );
      const res = await POST(req);
      expect(res.status).toBe(401);
    });

    it("returns 202 and queues installation events", async () => {
      const body = JSON.stringify({
        action: "created",
        installation: { id: 1 },
        sender: { id: 2 },
      });
      const req = makeRequest(body, {}, "installation");
      const res = await POST(req);
      expect(res.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledOnce();
    });

    it("returns 202 and queues installation_repositories events", async () => {
      const body = JSON.stringify({
        action: "added",
        installation: { id: 1 },
        repositories_added: [],
        sender: { id: 2 },
      });
      const req = makeRequest(body, {}, "installation_repositories");
      const res = await POST(req);
      expect(res.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledOnce();
    });

    it("returns 202 and queues pull_request synchronize events without synchronous processing", async () => {
      const spy = vi.spyOn(webhookRoute, "handlePullRequestSynchronize");
      const body = JSON.stringify({
        action: "synchronize",
        number: 42,
        pull_request: { id: 1, number: 42, head: { sha: "abcdef123456" } },
        repository: { id: 42, full_name: "org/repo" },
        installation: { id: 99 },
      });
      const req = makeRequest(body, { "x-github-delivery": "delivery-sync-42" }, "pull_request");
      const res = await POST(req);
      expect(res.status).toBe(202);
      expect(await res.json()).toMatchObject({ status: "queued", deliveryId: "delivery-sync-42" });
      expect(addWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({
          deliveryId: "delivery-sync-42",
          event: "pull_request",
          payload: expect.objectContaining({ action: "synchronize" }),
        }),
        expect.objectContaining({ jobId: "delivery-delivery-sync-42" }),
      );
      // Ensure no duplicate synchronous execution occurs in the request handler
      expect(spy).not.toHaveBeenCalled();
    });

    it("enqueues a pull_request.synchronize delivery exactly once and never runs the PR sync handler in the route (#885)", async () => {
      // Regression guard for the double-processing bug: the route used to call
      // handlePullRequestSynchronize() itself and then enqueue the same payload,
      // so the worker processed the delivery a second time. `spyOn` cannot see
      // a call made inside the route (the route no longer references the
      // function), so this asserts on what the handler would have touched had it
      // run: the repository lookup, the PR upsert, the installation client, the
      // changed-files fetch and the SBOM enqueue.
      const deliveryId = "delivery-885-regression";
      const body = JSON.stringify({
        action: "synchronize",
        number: 42,
        pull_request: { id: 1, number: 42, head: { sha: "abcdef123456" }, user: { login: "dev" } },
        repository: { id: 42, name: "repo", full_name: "org/repo", owner: { login: "org" } },
        installation: { id: 99 },
      });

      const res = await POST(
        makeRequest(body, { "x-github-delivery": deliveryId }, "pull_request"),
      );

      expect(res.status).toBe(202);
      expect(await res.json()).toMatchObject({ status: "queued", deliveryId });

      // Single processing path: one job, keyed by the deterministic delivery ID.
      expect(addWebhookJob).toHaveBeenCalledOnce();
      expect(addWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({
          deliveryId,
          event: "pull_request",
          payload: expect.objectContaining({ action: "synchronize" }),
        }),
        expect.objectContaining({ jobId: `delivery-${deliveryId}` }),
      );

      // No synchronous PR-sync work happened inside the request.
      expect(mockPrismaRepo.findUnique).not.toHaveBeenCalled();
      expect(mockPrismaPR.upsert).not.toHaveBeenCalled();
      expect(mockGetInstallationOctokit).not.toHaveBeenCalled();
      expect(mockOctokitListFiles).not.toHaveBeenCalled();
      expect(mockEnqueueSbomScan).not.toHaveBeenCalled();
    });

    it("returns 202 and queues branch_protection_rule events", async () => {
      const body = JSON.stringify({
        action: "created",
        rule: { name: "main" },
        repository: { full_name: "org/repo" },
      });
      const req = makeRequest(body, {}, "branch_protection_rule");
      const res = await POST(req);
      expect(res.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledOnce();
    });

    it("passes the delivery ID and event type to the queue", async () => {
      const deliveryId = "unique-delivery-xyz";
      const req = makeRequest(minimalPRPayload, { "x-github-delivery": deliveryId });
      await POST(req);
      expect(addWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({ deliveryId, event: "pull_request" }),
        expect.objectContaining({ jobId: `delivery-${deliveryId}`, replaceFailed: true }),
      );
    });

    it("uses X-GitHub-Delivery as correlationId and includes it in job data and response (#1537)", async () => {
      const deliveryId = "delivery-corr-test-999";
      const req = makeRequest(minimalPRPayload, { "x-github-delivery": deliveryId });
      const res = await POST(req);
      const json = await res.json();

      expect(res.status).toBe(202);
      expect(json).toMatchObject({
        status: "queued",
        deliveryId,
        correlationId: deliveryId,
      });

      expect(addWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({
          deliveryId,
          correlationId: deliveryId,
          event: "pull_request",
        }),
        expect.objectContaining({ jobId: `delivery-${deliveryId}` }),
      );
    });

    it("ensures duplicate delivery IDs map to identical deterministic job IDs for idempotency", async () => {
      const deliveryId = "delivery-duplicate-test-abc123";
      const req1 = makeRequest(minimalPRPayload, { "x-github-delivery": deliveryId });
      const req2 = makeRequest(minimalPRPayload, { "x-github-delivery": deliveryId });

      const res1 = await POST(req1);
      const res2 = await POST(req2);

      expect(res1.status).toBe(202);
      expect(res2.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledTimes(2);
      expect(addWebhookJob).toHaveBeenNthCalledWith(1, expect.objectContaining({ deliveryId }), {
        jobId: `delivery-${deliveryId}`,
        replaceFailed: true,
      });
      expect(addWebhookJob).toHaveBeenNthCalledWith(2, expect.objectContaining({ deliveryId }), {
        jobId: `delivery-${deliveryId}`,
        replaceFailed: true,
      });
    });
  });

  describe("deployment faults", () => {
    it("returns 500 when GITHUB_WEBHOOK_SECRET is not configured", async () => {
      delete process.env.GITHUB_WEBHOOK_SECRET;
      const req = makeRequest(minimalPRPayload);
      const res = await POST(req);
      expect(res.status).toBe(500);
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("does not allow unsigned requests when GITHUB_WEBHOOK_SECRET is unset", async () => {
      delete process.env.GITHUB_WEBHOOK_SECRET;
      const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": null });
      const res = await POST(req);
      expect(res.status).toBe(500);
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 500 when GITHUB_WEBHOOK_SECRET is empty string, rejecting unsigned requests", async () => {
      process.env.GITHUB_WEBHOOK_SECRET = "";
      const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": null });
      const res = await POST(req);
      expect(res.status).toBe(500);
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("returns 500 when GITHUB_WEBHOOK_SECRET is whitespace-only, rejecting unsigned and forged requests", async () => {
      process.env.GITHUB_WEBHOOK_SECRET = "   ";
      const req = makeRequest(minimalPRPayload, { "x-hub-signature-256": null });
      const res = await POST(req);
      expect(res.status).toBe(500);
      expect(addWebhookJob).not.toHaveBeenCalled();
    });
  });

  describe("handlePullRequestSynchronize — Webhook Ownership & Deduplication (Finding 1 & 6)", () => {
    const syncPayload = {
      action: "synchronize",
      number: 10,
      pull_request: {
        id: 999,
        number: 10,
        title: "Update deps",
        state: "open",
        head: { sha: "commit-sha-123", ref: "feature-branch" },
        user: { login: "developer-alice", avatar_url: "https://example.com/alice.png" },
      },
      repository: {
        id: 8888,
        name: "test-app",
        full_name: "acme/test-app",
        owner: { login: "acme" },
      },
      installation: { id: 777 },
    };

    beforeEach(() => {
      // The App credentials the installation client is built from.
      process.env.GITHUB_APP_ID = "12345";
      process.env.GITHUB_PRIVATE_KEY =
        "-----BEGIN RSA PRIVATE KEY-----\\nkey\\n-----END RSA PRIVATE KEY-----";

      mockGetInstallationOctokit.mockImplementation(async () => new Octokit());

      mockPrismaRepo.findUnique.mockResolvedValue({
        id: "repo-uuid-1",
        userId: "user-real-owner",
        fullName: "acme/test-app",
      });
      mockPrismaPR.upsert.mockResolvedValue({
        id: "pr-uuid-1",
      });
      mockOctokitListFiles.mockResolvedValue({
        data: [{ filename: "package.json" }],
      });
      mockOctokitGetContent.mockResolvedValue({
        data: {
          content: Buffer.from(JSON.stringify({ dependencies: { lodash: "4.17.20" } })).toString(
            "base64",
          ),
        },
      });
    });

    it("authenticates as the App installation that sent the delivery", async () => {
      // This used to build `new Octokit({ auth: process.env.GITHUB_TOKEN })`.
      // GITHUB_TOKEN is in no env schema and is set nowhere, so the client was
      // anonymous: private repositories 404ed and both fetch helpers swallow
      // their errors, so no manifest was ever scanned and nothing was logged.
      await handlePullRequestSynchronize(syncPayload, "delivery-uuid-99");

      expect(mockGetInstallationOctokit).toHaveBeenCalledWith(777);
      expect(mockEnqueueSbomScan).toHaveBeenCalled();
    });

    it("resolves repository and PR ownership correctly, passing real userId, repositoryId, and pullRequestId", async () => {
      await handlePullRequestSynchronize(syncPayload, "delivery-uuid-99");

      expect(mockPrismaRepo.findUnique).toHaveBeenCalledWith({
        where: { githubId: BigInt(8888) },
      });

      expect(mockPrismaPR.upsert).toHaveBeenCalledWith({
        where: { githubId: BigInt(999) },
        update: expect.objectContaining({
          title: "Update deps",
          state: "OPEN",
        }),
        create: expect.objectContaining({
          githubId: BigInt(999),
          prNumber: 10,
          title: "Update deps",
          state: "OPEN",
          status: "REVIEW_REQUIRED",
          authorLogin: "developer-alice",
          authorAvatarUrl: "https://example.com/alice.png",
          repositoryId: "repo-uuid-1",
        }),
      });

      expect(mockEnqueueSbomScan).toHaveBeenCalledWith(
        expect.objectContaining({
          fileName: "package.json",
          userId: "user-real-owner",
          repositoryId: "repo-uuid-1",
          pullRequestId: "pr-uuid-1",
        }),
        expect.objectContaining({
          dedupeKey: "webhook:repo-uuid-1:pr-uuid-1:commit-sha-123:package.json",
          jobId: "sbom-repo-uuid-1-pr-uuid-1-commit-sha-123-package_json",
          deliveryId: "delivery-uuid-99",
        }),
      );

      // Verify no empty string or fake userId is sent
      const callData = mockEnqueueSbomScan.mock.calls[0][0];
      expect(callData.userId).not.toBe("");
      expect(callData.userId).toBe("user-real-owner");
    });

    it("finds a manifest past the first page of changed files", async () => {
      // 45 changed files, the manifest last. GitHub pages this endpoint 30 at a
      // time unless asked for more, and a request without `page` is page 1.
      const changed = [
        ...Array.from({ length: 44 }, (_, i) => ({ filename: `src/file-${i}.ts` })),
        { filename: "package.json" },
      ];
      mockOctokitListFiles.mockImplementation(
        async ({ page = 1, per_page = 30 }: { page?: number; per_page?: number }) => ({
          data: changed.slice((page - 1) * per_page, page * per_page),
        }),
      );

      await handlePullRequestSynchronize(syncPayload, "delivery-uuid-99");

      expect(mockEnqueueSbomScan).toHaveBeenCalledWith(
        expect.objectContaining({ fileName: "package.json" }),
        expect.anything(),
      );
    });

    it("skips SBOM enqueue when repository cannot be resolved in SecureFlow database", async () => {
      mockPrismaRepo.findUnique.mockResolvedValue(null);

      await handlePullRequestSynchronize(syncPayload, "delivery-uuid-99");

      expect(mockEnqueueSbomScan).not.toHaveBeenCalled();
      expect(mockPrismaPR.upsert).not.toHaveBeenCalled();
    });

    it("reads manifests at the PR's head commit, not by branch name on the base repository", async () => {
      // A pull request from a fork whose branch is also called `main`. The base
      // repository's `main` has an older manifest; the PR's commit has the new one.
      const forkPayload = {
        ...syncPayload,
        pull_request: {
          ...syncPayload.pull_request,
          head: {
            sha: "fork-head-sha",
            ref: "main",
            repo: { full_name: "contributor/test-app" },
          },
        },
      };
      const encode = (deps: Record<string, string>) => ({
        data: { content: Buffer.from(JSON.stringify({ dependencies: deps })).toString("base64") },
      });
      mockOctokitGetContent.mockImplementation(async ({ ref }: { ref: string }) =>
        ref === "fork-head-sha" ? encode({ lodash: "4.17.20" }) : encode({ lodash: "4.17.21" }),
      );

      await handlePullRequestSynchronize(forkPayload, "delivery-uuid-99");

      expect(mockOctokitGetContent).toHaveBeenCalledWith(
        expect.objectContaining({ owner: "acme", repo: "test-app", ref: "fork-head-sha" }),
      );
      const { content } = mockEnqueueSbomScan.mock.calls[0][0];
      expect(JSON.parse(content).dependencies.lodash).toBe("4.17.20");
    });

    it("skips SBOM enqueue when repository has no owner (empty userId)", async () => {
      mockPrismaRepo.findUnique.mockResolvedValue({
        id: "repo-uuid-orphan",
        userId: "",
      });

      await handlePullRequestSynchronize(syncPayload, "delivery-uuid-99");

      expect(mockEnqueueSbomScan).not.toHaveBeenCalled();
    });

    it("uses a stable logical dedupe key across redeliveries of the same PR commit", async () => {
      await handlePullRequestSynchronize(syncPayload, "delivery-attempt-1");
      await handlePullRequestSynchronize(syncPayload, "delivery-attempt-2");

      expect(mockEnqueueSbomScan).toHaveBeenCalledTimes(2);

      const firstOptions = mockEnqueueSbomScan.mock.calls[0][1];
      const secondOptions = mockEnqueueSbomScan.mock.calls[1][1];

      // Delivery IDs differ
      expect(firstOptions.deliveryId).toBe("delivery-attempt-1");
      expect(secondOptions.deliveryId).toBe("delivery-attempt-2");

      // Stable logical dedupe keys and jobIds are identical
      expect(firstOptions.dedupeKey).toBe(secondOptions.dedupeKey);
      expect(firstOptions.jobId).toBe(secondOptions.jobId);
      expect(firstOptions.dedupeKey).toBe(
        "webhook:repo-uuid-1:pr-uuid-1:commit-sha-123:package.json",
      );
    });

    it("re-enqueues the same SBOM job IDs when a delivery is retried after a partial failure (#885)", async () => {
      // Attempt 1 enqueues the first manifest, then the queue fails on the
      // second (Redis blip). The worker retries the whole delivery. The retry
      // must address the same jobs by the same IDs and dedupe keys, so BullMQ
      // collapses what already ran instead of producing a second set of SBOM
      // scans (and with them duplicate vulnerability findings for this
      // PR/commit).
      mockOctokitListFiles.mockResolvedValue({
        data: [{ filename: "package.json" }, { filename: "services/api/requirements.txt" }],
      });
      mockEnqueueSbomScan
        .mockResolvedValueOnce(undefined)
        .mockRejectedValueOnce(new Error("Redis unavailable"));

      await handlePullRequestSynchronize(syncPayload, "delivery-retry-885"); // attempt 1
      await handlePullRequestSynchronize(syncPayload, "delivery-retry-885"); // retry

      const options = mockEnqueueSbomScan.mock.calls.map((call) => call[1]);
      expect(options).toHaveLength(4);

      const firstAttempt = options.slice(0, 2);
      const retry = options.slice(2, 4);

      // The retry addresses exactly the jobs attempt 1 did...
      expect(retry.map((o) => o.jobId)).toEqual(firstAttempt.map((o) => o.jobId));
      expect(retry.map((o) => o.dedupeKey)).toEqual(firstAttempt.map((o) => o.dedupeKey));

      // ...so across both attempts there are only two distinct jobs, one per
      // manifest at this head SHA, not four.
      expect(new Set(options.map((o) => o.jobId)).size).toBe(2);
      expect(options[0].jobId).toBe("sbom-repo-uuid-1-pr-uuid-1-commit-sha-123-package_json");
      expect(options[1].jobId).toBe(
        "sbom-repo-uuid-1-pr-uuid-1-commit-sha-123-services_api_requirements_txt",
      );

      // The PR record is upserted by its GitHub ID both times, never created twice.
      expect(mockPrismaPR.upsert).toHaveBeenCalledTimes(2);
      for (const [args] of mockPrismaPR.upsert.mock.calls) {
        expect(args.where).toEqual({ githubId: BigInt(999) });
      }
    });

    it("passes a job id without `:`, which BullMQ rejects as a custom id", async () => {
      await handlePullRequestSynchronize(syncPayload, "delivery-uuid-99");

      expect(mockEnqueueSbomScan.mock.calls[0][1].jobId).not.toContain(":");
    });
  });

  describe("merge_group event (#1864)", () => {
    const mergeGroupPayload = JSON.stringify({
      action: "checks_requested",
      merge_group: {
        head_sha: "head-sha-merge-123",
        head_ref: "refs/heads/gh-readonly-queue/main/pr-42-base-sha-123",
        base_sha: "base-sha-123",
        base_ref: "refs/heads/main",
      },
      repository: {
        id: 12345,
        name: "test-repo",
        full_name: "acme/test-repo",
        owner: { login: "acme" },
      },
      installation: { id: 9876 },
    });

    it("enqueues a webhook job when action is checks_requested", async () => {
      const req = makeRequest(mergeGroupPayload, {}, "merge_group");
      const res = await POST(req);

      expect(res.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({
          event: "merge_group",
          payload: expect.objectContaining({
            action: "checks_requested",
            merge_group: expect.objectContaining({ head_sha: "head-sha-merge-123" }),
          }),
        }),
        expect.any(Object),
      );
    });
  });

  describe("check_run and check_suite event routing (#1863)", () => {
    beforeEach(() => {
      process.env.GITHUB_APP_ID = "12345";
    });

    it("enqueues a job for check_run rerequested when created by SecureFlow", async () => {
      const payload = JSON.stringify({
        action: "rerequested",
        check_run: {
          id: 1001,
          name: "SecureFlow Scan",
          head_sha: "abc123",
          app: { id: 12345, name: "SecureFlow" },
          pull_requests: [{ number: 42, id: 99, head: { sha: "abc123" } }],
        },
        repository: { id: 1, full_name: "acme/repo", owner: { login: "acme" } },
        installation: { id: 111 },
      });

      const req = makeRequest(payload, {}, "check_run");
      const res = await POST(req);

      expect(res.status).toBe(202);
      expect(await res.json()).toMatchObject({ status: "queued" });
      expect(addWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({
          event: "check_run",
          payload: expect.objectContaining({ action: "rerequested" }),
        }),
        expect.any(Object),
      );
    });

    it("acknowledges with 200 without enqueuing when action is not checks_requested", async () => {
      const untrackedPayload = JSON.stringify({
        action: "destroyed",
        merge_group: { head_sha: "head-123" },
      });
      const req = makeRequest(untrackedPayload, {}, "merge_group");
      const res = await POST(req);

      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.message).toBe("Action not tracked");
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("ignores check_run actions other than rerequested", async () => {
      const payload = JSON.stringify({
        action: "completed",
        check_run: { id: 1001, name: "SecureFlow Scan" },
      });

      const req = makeRequest(payload, {}, "check_run");
      const res = await POST(req);

      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({ message: "Action not tracked" });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("ignores check_run not created by SecureFlow (foreign app or different check name)", async () => {
      const foreignCheckPayload = JSON.stringify({
        action: "rerequested",
        check_run: {
          id: 2002,
          name: "codecov/patch",
          app: { id: 9999, name: "Codecov" },
        },
      });

      const req = makeRequest(foreignCheckPayload, {}, "check_run");
      const res = await POST(req);

      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({
        message: "Check run not created by SecureFlow ignored",
      });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("enqueues a job for check_suite rerequested when app matches SecureFlow", async () => {
      const payload = JSON.stringify({
        action: "rerequested",
        check_suite: {
          id: 3003,
          head_sha: "def456",
          app: { id: 12345, name: "SecureFlow", slug: "secureflow" },
          pull_requests: [{ number: 42, id: 99 }],
        },
        repository: { id: 1, full_name: "acme/repo" },
        installation: { id: 111 },
      });

      const req = makeRequest(payload, {}, "check_suite");
      const res = await POST(req);

      expect(res.status).toBe(202);
      expect(await res.json()).toMatchObject({ status: "queued" });
      expect(addWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({
          event: "check_suite",
          payload: expect.objectContaining({ action: "rerequested" }),
        }),
        expect.any(Object),
      );
    });

    it("ignores check_suite from foreign apps", async () => {
      const foreignSuitePayload = JSON.stringify({
        action: "rerequested",
        check_suite: {
          id: 4004,
          app: { id: 8888, name: "Dependabot", slug: "dependabot" },
        },
      });

      const req = makeRequest(foreignSuitePayload, {}, "check_suite");
      const res = await POST(req);

      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({
        message: "Check suite not created by SecureFlow ignored",
      });
      expect(addWebhookJob).not.toHaveBeenCalled();
    });

    it("ignores foreign check_run spoofing check name when GITHUB_APP_ID is unset (#2726)", async () => {
      const prevAppId = process.env.GITHUB_APP_ID;
      delete process.env.GITHUB_APP_ID;
      try {
        const spoofedPayload = JSON.stringify({
          action: "rerequested",
          check_run: {
            id: 5005,
            name: "SecureFlow Scan",
            app: { id: 9999, name: "Other App", slug: "other-app" },
          },
        });
        const req = makeRequest(spoofedPayload, {}, "check_run");
        const res = await POST(req);
        expect(res.status).toBe(200);
        expect(await res.json()).toMatchObject({
          message: "Check run not created by SecureFlow ignored",
        });
        expect(addWebhookJob).not.toHaveBeenCalled();
      } finally {
        if (prevAppId !== undefined) process.env.GITHUB_APP_ID = prevAppId;
      }
    });
  });

  describe("pull_request draft, ready_for_review, and skip-secureflow label payloads (#2369)", () => {
    it.each([
      [
        "draft opened",
        {
          action: "opened",
          pull_request: {
            id: 501,
            number: 51,
            draft: true,
            head: { sha: "abc" },
            user: { login: "dev" },
          },
          repository: { id: 1, full_name: "acme/repo" },
          installation: { id: 111 },
        },
      ],
      [
        "ready_for_review",
        {
          action: "ready_for_review",
          pull_request: {
            id: 502,
            number: 52,
            draft: false,
            head: { sha: "def" },
            user: { login: "dev" },
          },
          repository: { id: 1, full_name: "acme/repo" },
          installation: { id: 111 },
        },
      ],
      [
        "skip-secureflow label",
        {
          action: "synchronize",
          pull_request: {
            id: 503,
            number: 53,
            draft: false,
            labels: [{ name: "skip-secureflow" }],
            head: { sha: "ghi" },
            user: { login: "dev" },
          },
          repository: { id: 1, full_name: "acme/repo" },
          installation: { id: 111 },
        },
      ],
    ])(
      "accepts and enqueues %s pull_request webhook with preserved metadata",
      async (_label, bodyObj) => {
        const req = makeRequest(JSON.stringify(bodyObj), {}, "pull_request");
        const res = await POST(req);

        expect(res.status).toBe(202);
        expect(addWebhookJob).toHaveBeenCalledWith(
          expect.objectContaining({
            event: "pull_request",
            payload: expect.objectContaining({
              action: bodyObj.action,
              pull_request: expect.objectContaining({ id: bodyObj.pull_request.id }),
            }),
          }),
          expect.any(Object),
        );
      },
    );
  });

  describe("issue_comment /secureflow rescan pre-filtering (#2500)", () => {
    it("enqueues a job for PR issue_comment created with /secureflow rescan", async () => {
      const payload = JSON.stringify({
        action: "created",
        issue: {
          number: 88,
          pull_request: { url: "https://api.github.com/repos/acme/repo/pulls/88" },
        },
        comment: { id: 901, body: "/secureflow rescan", user: { login: "alice", type: "User" } },
        repository: { id: 1, name: "repo", full_name: "acme/repo", owner: { login: "acme" } },
        installation: { id: 111 },
      });

      const res = await POST(makeRequest(payload, {}, "issue_comment"));
      expect(res.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledTimes(1);
    });

    it.each([
      [
        "plain issue without pull_request",
        {
          action: "created",
          issue: { number: 88 },
          comment: { id: 902, body: "/secureflow rescan", user: { login: "alice" } },
          repository: { id: 1, name: "repo", full_name: "acme/repo", owner: { login: "acme" } },
          installation: { id: 111 },
        },
      ],
      [
        "unrelated comment body",
        {
          action: "created",
          issue: {
            number: 88,
            pull_request: { url: "https://api.github.com/repos/acme/repo/pulls/88" },
          },
          comment: { id: 903, body: "LGTM!", user: { login: "alice" } },
          repository: { id: 1, name: "repo", full_name: "acme/repo", owner: { login: "acme" } },
          installation: { id: 111 },
        },
      ],
      [
        "edited action",
        {
          action: "edited",
          issue: {
            number: 88,
            pull_request: { url: "https://api.github.com/repos/acme/repo/pulls/88" },
          },
          comment: { id: 904, body: "/secureflow rescan", user: { login: "alice" } },
          repository: { id: 1, name: "repo", full_name: "acme/repo", owner: { login: "acme" } },
          installation: { id: 111 },
        },
      ],
    ])("acknowledges with 200 without enqueuing for %s", async (_label, bodyObj) => {
      const res = await POST(makeRequest(JSON.stringify(bodyObj), {}, "issue_comment"));
      expect(res.status).toBe(200);
      expect(addWebhookJob).not.toHaveBeenCalled();
    });
    it("enqueues a job for PR issue_comment created with /secureflow explain F-123 (#3271)", async () => {
      const payload = JSON.stringify({
        action: "created",
        issue: {
          number: 88,
          pull_request: { url: "https://api.github.com/repos/acme/repo/pulls/88" },
        },
        comment: {
          id: 905,
          body: "/secureflow explain F-123",
          user: { login: "alice", type: "User" },
        },
        repository: { id: 1, name: "repo", full_name: "acme/repo", owner: { login: "acme" } },
        installation: { id: 111 },
      });

      const res = await POST(makeRequest(payload, {}, "issue_comment"));
      expect(res.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({
          event: "issue_comment",
          payload: expect.objectContaining({
            comment: expect.objectContaining({ body: "/secureflow explain F-123" }),
          }),
        }),
        expect.any(Object),
      );
    });
  });

  describe("pull_request edited description secret rescan (#3002)", () => {
    it("accepts and enqueues pull_request edited events for metadata secret rescanning", async () => {
      const editedPayload = {
        action: "edited",
        installation: { id: 111 },
        repository: {
          id: 1,
          name: "repo",
          full_name: "acme/repo",
          owner: { login: "acme" },
        },
        pull_request: {
          id: 555,
          number: 88,
          title: "Update docs",
          body: `Leaked token: ${["ghp_", "9876543210abcdefghijklmnopqrstuvwxyz"].join("")}`,
          state: "open",
          head: { sha: "abc123def456" },
        },
      };

      const res = await POST(
        makeRequest(
          JSON.stringify(editedPayload),
          { "x-github-delivery": "deliv-pr-edited-1" },
          "pull_request",
        ),
      );
      expect(res.status).toBe(202);
      expect(addWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({
          event: "pull_request",
          deliveryId: "deliv-pr-edited-1",
        }),
        expect.any(Object),
      );
    });
  });
});
