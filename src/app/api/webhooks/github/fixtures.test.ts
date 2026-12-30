import { describe, it, expect, vi, beforeEach } from "vitest";
import { createHmac } from "crypto";
import fs from "fs";
import path from "path";

const {
  mockAddWebhookJob,
  mockEnqueueWebhookScanJob,
  mockRecordLatestPullRequestHead,
  mockRecordWebhookDelivery,
  mockClaimPersistentWebhookDelivery,
  mockReleaseWebhookDelivery,
  mockRedisSet,
  mockRedisDel,
  mockPrismaRepo,
  mockPrismaPR,
  mockPrismaWebhookEvent,
  mockPrismaWebhookDlq,
} = vi.hoisted(() => ({
  mockAddWebhookJob: vi.fn(async () => {}),
  mockEnqueueWebhookScanJob: vi.fn(async () => ({
    scanJob: { id: "sj-fixture-1" },
    commitDeduplicated: false,
  })),
  mockRecordLatestPullRequestHead: vi.fn(async () => {}),
  mockRecordWebhookDelivery: vi.fn(async () => true),
  mockClaimPersistentWebhookDelivery: vi.fn(async () => ({ acquired: true })),
  mockReleaseWebhookDelivery: vi.fn(async () => {}),
  mockRedisSet: vi.fn(),
  mockRedisDel: vi.fn(),
  mockPrismaRepo: { findUnique: vi.fn() },
  mockPrismaPR: { upsert: vi.fn() },
  mockPrismaWebhookEvent: {
    create: vi.fn().mockResolvedValue({ id: "we-1" }),
    deleteMany: vi.fn().mockResolvedValue({ count: 1 }),
  },
  mockPrismaWebhookDlq: {
    create: vi.fn().mockResolvedValue({ id: "dlq-1" }),
  },
}));

vi.mock("@/lib/logger", () => {
  const logger = {
    warn: vi.fn(),
    info: vi.fn(),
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

vi.mock("bullmq", () => ({
  Worker: vi.fn().mockImplementation(function (this: any) {
    this.on = vi.fn();
  }),
  Queue: vi.fn().mockImplementation(function (this: any) {
    this.add = vi.fn();
  }),
  DelayedError: class DelayedError extends Error {},
}));

vi.mock("@/lib/queue/sbomQueue", () => ({
  enqueueSbomScan: vi.fn(async () => {}),
}));

vi.mock("@/lib/queue/webhookQueue", () => ({
  addWebhookJob: mockAddWebhookJob,
}));

vi.mock("@/lib/queue/webhook-scan-job", () => ({
  enqueueWebhookScanJob: mockEnqueueWebhookScanJob,
}));

vi.mock("@/lib/scanner/pull-request-head", () => ({
  recordLatestPullRequestHead: mockRecordLatestPullRequestHead,
}));

vi.mock("@/lib/webhooks/delivery-recorder", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/webhooks/delivery-recorder")>();
  return {
    ...actual,
    recordWebhookDelivery: mockRecordWebhookDelivery,
  };
});

vi.mock("@/lib/github/webhook-dedup", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/github/webhook-dedup")>();
  return {
    ...actual,
    claimPersistentWebhookDelivery: mockClaimPersistentWebhookDelivery,
    releaseWebhookDelivery: mockReleaseWebhookDelivery,
  };
});

vi.mock("@/lib/github/webhook-ip-allowlist", () => ({
  verifyGithubWebhookSourceIp: vi.fn(async () => ({ allowed: true, reason: "disabled" })),
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    repository: mockPrismaRepo,
    pullRequest: mockPrismaPR,
    webhookEvent: mockPrismaWebhookEvent,
    webhookDlq: mockPrismaWebhookDlq,
  },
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
}));

import { POST } from "@/app/api/webhooks/github/route";
import { buildPullRequestFacts, classifyPullRequestAction } from "@/lib/github/pull-request-facts";
import { resetInMemoryWebhookSecretStore } from "@/lib/github/webhook-secret-store";
import { resetPrRescanMemoryRateLimit } from "@/lib/github/rescan-command";

const FIXTURES_DIR = path.join(__dirname, "__fixtures__");
const SECRET = "test-fixture-webhook-secret";

function loadFixtureRaw(filename: string): string {
  return fs.readFileSync(path.join(FIXTURES_DIR, filename), "utf8");
}

function loadFixtureJson(filename: string): Record<string, any> {
  return JSON.parse(loadFixtureRaw(filename));
}

function sign(body: string) {
  return "sha256=" + createHmac("sha256", SECRET).update(body).digest("hex");
}

function makeSignedRequest(body: string, event: string, deliveryId: string) {
  const headers: Record<string, string | null> = {
    "x-hub-signature-256": sign(body),
    "x-github-event": event,
    "x-github-delivery": deliveryId,
    "content-type": "application/json",
  };
  return {
    headers: {
      get: (k: string) => headers[k.toLowerCase()] ?? null,
      has: (k: string) => Boolean(headers[k.toLowerCase()]),
    },
    text: vi.fn(async () => body),
    json: vi.fn(async () => JSON.parse(body)),
    ip: "140.82.115.1",
  } as any;
}

describe("GitHub Webhook Fixtures (#2541)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetInMemoryWebhookSecretStore();
    resetPrRescanMemoryRateLimit();
    process.env.GITHUB_WEBHOOK_SECRET = SECRET;
    process.env.GITHUB_APP_ID = "100001";
    delete process.env.RESCAN_RATE_LIMIT;
    delete process.env.GITHUB_WEBHOOK_MAX_BYTES;
    mockRedisSet.mockResolvedValue("OK");
    mockRedisDel.mockResolvedValue(1);
    mockClaimPersistentWebhookDelivery.mockResolvedValue({ acquired: true });
    mockEnqueueWebhookScanJob.mockResolvedValue({
      scanJob: { id: "sj-fixture-1" },
      commitDeduplicated: false,
    });
  });

  it("contains only sanitized fixtures with no real tokens, emails, or private repositories", () => {
    const files = fs.readdirSync(FIXTURES_DIR).filter((name) => name.endsWith(".json"));
    expect(files.length).toBeGreaterThanOrEqual(8);

    const tokenPattern =
      /(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----/;
    const emailPattern = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;

    for (const file of files) {
      const raw = loadFixtureRaw(file);
      expect(raw).not.toMatch(tokenPattern);

      const emails = raw.match(emailPattern) ?? [];
      for (const email of emails) {
        expect(email.endsWith(".invalid")).toBe(true);
      }

      const parsed = JSON.parse(raw);
      if (parsed.repository) {
        expect(parsed.repository.private).toBe(false);
        expect(parsed.repository.full_name).toMatch(/^example-org\//);
      }
      if (Array.isArray(parsed.repositories)) {
        for (const repo of parsed.repositories) {
          expect(repo.private).toBe(false);
          expect(repo.full_name).toMatch(/^example-org\//);
        }
      }
    }

    expect(fs.existsSync(path.join(FIXTURES_DIR, "README.md"))).toBe(true);
  });

  it.each([
    {
      file: "pull_request.opened.json",
      expectedAction: "opened",
      expectedClassification: "scan",
      shouldRecordHead: true,
      expectedNumber: 101,
    },
    {
      file: "pull_request.fork.opened.json",
      expectedAction: "opened",
      expectedClassification: "scan",
      shouldRecordHead: true,
      expectedNumber: 102,
    },
    {
      file: "pull_request.synchronize.json",
      expectedAction: "synchronize",
      expectedClassification: "scan",
      shouldRecordHead: true,
      expectedNumber: 101,
    },
    {
      file: "pull_request.reopened.json",
      expectedAction: "reopened",
      expectedClassification: "scan",
      shouldRecordHead: true,
      expectedNumber: 101,
    },
    {
      file: "pull_request.closed.json",
      expectedAction: "closed",
      expectedClassification: "metadata",
      shouldRecordHead: false,
      expectedNumber: 101,
    },
    {
      file: "pull_request.unknown-action.json",
      expectedAction: "labeled",
      expectedClassification: "ignore",
      shouldRecordHead: false,
      expectedNumber: 101,
    },
  ])(
    "routes pull_request fixture $file ($expectedAction) cleanly without errors",
    async ({ file, expectedAction, expectedClassification, shouldRecordHead, expectedNumber }) => {
      const raw = loadFixtureRaw(file);
      const parsed = loadFixtureJson(file);

      expect(classifyPullRequestAction(parsed.action)).toBe(expectedClassification);

      const req = makeSignedRequest(raw, "pull_request", `delivery-${file}`);
      const res = await POST(req);
      expect(res.status).toBe(202);
      const json = await res.json();
      expect(json.status).toBe("queued");

      expect(mockAddWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({
          event: "pull_request",
          payload: expect.objectContaining({
            action: expectedAction,
            repository: expect.objectContaining({ full_name: "example-org/sample-app" }),
          }),
        }),
        expect.any(Object),
      );

      expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "pull_request",
          action: expectedAction,
          repository: "example-org/sample-app",
          installationId: "920001",
          outcome: "queued",
        }),
      );

      if (shouldRecordHead) {
        expect(mockRecordLatestPullRequestHead).toHaveBeenCalledWith(
          "example-org/sample-app",
          expectedNumber,
          parsed.pull_request.head.sha,
        );
      } else {
        expect(mockRecordLatestPullRequestHead).not.toHaveBeenCalled();
      }
    },
  );

  it("extracts MERGED PR facts from pull_request.closed.json fixture", () => {
    const closedPayload = loadFixtureJson("pull_request.closed.json");
    const facts = buildPullRequestFacts(closedPayload.pull_request);
    expect(facts.state).toBe("MERGED");
    expect(facts.authorLogin).toBe("octo-dev");
  });

  it.each([
    { file: "installation.created.json", expectedAction: "created" },
    { file: "installation.deleted.json", expectedAction: "deleted" },
    { file: "installation.unknown-action.json", expectedAction: "new_permissions_accepted" },
  ])(
    "routes installation fixture $file ($expectedAction) cleanly without errors",
    async ({ file, expectedAction }) => {
      const raw = loadFixtureRaw(file);
      const req = makeSignedRequest(raw, "installation", `delivery-${file}`);

      const res = await POST(req);
      expect(res.status).toBe(202);
      const json = await res.json();
      expect(json.status).toBe("queued");

      expect(mockAddWebhookJob).toHaveBeenCalledWith(
        expect.objectContaining({
          event: "installation",
          payload: expect.objectContaining({
            action: expectedAction,
            installation: expect.objectContaining({ id: 920001 }),
          }),
        }),
        expect.any(Object),
      );

      expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "installation",
          action: expectedAction,
          installationId: "920001",
          outcome: "queued",
        }),
      );
    },
  );

  it("ignores untracked GitHub events without errors", async () => {
    const raw = loadFixtureRaw("pull_request.opened.json");
    const req = makeSignedRequest(raw, "gollum", "delivery-untracked-event");

    const res = await POST(req);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ message: "Event not tracked" });
    expect(mockAddWebhookJob).not.toHaveBeenCalled();
  });

  describe("check_run & check_suite rerequested fixtures (#2726)", () => {
    it.each([
      {
        event: "check_run",
        file: "check_run.rerequested.json",
        expectedHeadSha: "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
      },
      {
        event: "check_suite",
        file: "check_suite.rerequested.json",
        expectedHeadSha: "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
      },
    ])(
      "enqueues rescan for $event fixture $file preserving the same head SHA",
      async ({ event, file, expectedHeadSha }) => {
        const raw = loadFixtureRaw(file);
        const req = makeSignedRequest(raw, event, `delivery-${file}`);

        const res = await POST(req);
        expect(res.status).toBe(202);
        const json = await res.json();
        expect(json.status).toBe("queued");

        expect(mockAddWebhookJob).toHaveBeenCalledWith(
          expect.objectContaining({
            event,
            payload: expect.objectContaining({
              action: "rerequested",
              repository: expect.objectContaining({ full_name: "example-org/sample-app" }),
              ...(event === "check_run"
                ? { check_run: expect.objectContaining({ head_sha: expectedHeadSha }) }
                : { check_suite: expect.objectContaining({ head_sha: expectedHeadSha }) }),
            }),
          }),
          expect.any(Object),
        );
        expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
          expect.objectContaining({
            eventType: event,
            action: "rerequested",
            repository: "example-org/sample-app",
            installationId: "920001",
            outcome: "queued",
          }),
        );
      },
    );

    it.each([
      {
        event: "check_run",
        file: "check_run.foreign-app.json",
        expectedMessage: "Check run not created by SecureFlow ignored",
      },
      {
        event: "check_suite",
        file: "check_suite.foreign-app.json",
        expectedMessage: "Check suite not created by SecureFlow ignored",
      },
    ])(
      "ignores foreign-app fixture $file without enqueuing a scan",
      async ({ event, file, expectedMessage }) => {
        const raw = loadFixtureRaw(file);
        const req = makeSignedRequest(raw, event, `delivery-${file}`);

        const res = await POST(req);
        expect(res.status).toBe(200);
        expect(await res.json()).toMatchObject({ message: expectedMessage });
        expect(mockEnqueueWebhookScanJob).not.toHaveBeenCalled();
        expect(mockAddWebhookJob).not.toHaveBeenCalled();
        expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
          expect.objectContaining({
            eventType: event,
            outcome: "ignored",
            reasonCode: "FOREIGN_CHECK",
          }),
        );
      },
    );

    it.each([
      { event: "check_run", file: "check_run.rerequested.json" },
      { event: "check_suite", file: "check_suite.rerequested.json" },
    ])(
      "enforces per-PR rate limiting on $event rerequested while isolating other PRs",
      async ({ event, file }) => {
        process.env.RESCAN_RATE_LIMIT = "2";
        const raw = loadFixtureRaw(file);

        // First 2 reruns for PR #101 succeed
        for (let i = 1; i <= 2; i++) {
          const req = makeSignedRequest(raw, event, `delivery-${event}-pr101-${i}`);
          const res = await POST(req);
          expect(res.status).toBe(202);
        }

        // 3rd rerun for PR #101 is rate limited (429) without enqueuing
        const limitedReq = makeSignedRequest(raw, event, `delivery-${event}-pr101-3`);
        const limitedRes = await POST(limitedReq);
        expect(limitedRes.status).toBe(429);
        expect(limitedRes.headers.get("Retry-After")).toBeTruthy();
        expect(await limitedRes.json()).toMatchObject({ reasonCode: "RATE_LIMITED" });
        expect(mockAddWebhookJob).toHaveBeenCalledTimes(2);
        expect(mockRecordWebhookDelivery).toHaveBeenLastCalledWith(
          expect.objectContaining({
            eventType: event,
            outcome: "rejected",
            reasonCode: "RATE_LIMITED",
            repository: "example-org/sample-app",
          }),
        );

        // Another PR (#202) on the same repo still succeeds under its own per-PR bucket
        const parsedOtherPr = loadFixtureJson(file);
        if (event === "check_run") {
          parsedOtherPr.check_run.pull_requests[0].number = 202;
        } else {
          parsedOtherPr.check_suite.pull_requests[0].number = 202;
        }
        const otherPrReq = makeSignedRequest(
          JSON.stringify(parsedOtherPr),
          event,
          `delivery-${event}-pr202-1`,
        );
        const otherPrRes = await POST(otherPrReq);
        expect(otherPrRes.status).toBe(202);
        expect(mockAddWebhookJob).toHaveBeenCalledTimes(3);
      },
    );
  });

  describe("check_run requested_action fixtures (#3273)", () => {
    it.each([
      {
        file: "check_run.requested_action.dismiss.json",
        expectedAction: "dismiss_findings",
      },
      {
        file: "check_run.requested_action.create_issue.json",
        expectedAction: "create_issue",
      },
    ])(
      "routes valid check_run $expectedAction fixture to webhook queue",
      async ({ file, expectedAction }) => {
        const raw = loadFixtureRaw(file);
        const req = makeSignedRequest(raw, "check_run", `delivery-${file}`);

        const res = await POST(req);
        expect(res.status).toBe(202);
        expect(await res.json()).toMatchObject({ status: "queued" });
        expect(mockAddWebhookJob).toHaveBeenCalledWith(
          expect.objectContaining({
            event: "check_run",
            payload: expect.objectContaining({
              action: "requested_action",
              requested_action: expect.objectContaining({ identifier: expectedAction }),
            }),
          }),
          expect.any(Object),
        );
      },
    );

    it("ignores unsupported requested_action identifiers without enqueuing", async () => {
      const payload = loadFixtureJson("check_run.requested_action.dismiss.json");
      payload.requested_action.identifier = "unsupported_action";
      const req = makeSignedRequest(
        JSON.stringify(payload),
        "check_run",
        "delivery-unsupported-action",
      );

      const res = await POST(req);
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({ message: "Check run requested action not tracked" });
      expect(mockAddWebhookJob).not.toHaveBeenCalled();
    });
  });
});
