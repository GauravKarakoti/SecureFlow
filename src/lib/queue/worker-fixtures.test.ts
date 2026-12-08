vi.mock("@/lib/github/throttling", () => ({ ThrottledOctokit: class {} }));
import { describe, it, expect, vi, beforeEach } from "vitest";
import fs from "fs";
import path from "path";

const {
  mockHandlePullRequestSynchronize,
  mockRecordWebhookDelivery,
  mockAcquireSlot,
  mockReleaseSlot,
  mockFetchPullRequestFiles,
  mockPostScanCheckRun,
  mockPrismaRepo,
  mockPrismaPR,
  mockPrismaAuditLog,
  mockPrismaAccount,
  mockPrismaWebhookEvent,
  mockPrismaTransaction,
} = vi.hoisted(() => {
  const releaseSlot = vi.fn().mockResolvedValue(undefined);
  return {
    mockHandlePullRequestSynchronize: vi.fn().mockResolvedValue(undefined),
    mockRecordWebhookDelivery: vi.fn().mockResolvedValue(true),
    mockAcquireSlot: vi.fn().mockResolvedValue(releaseSlot),
    mockReleaseSlot: releaseSlot,
    mockFetchPullRequestFiles: vi
      .fn()
      .mockResolvedValue({ files: [], truncated: false, totalCount: 0 }),
    mockPostScanCheckRun: vi.fn().mockResolvedValue({ id: 501 }),
    mockPrismaRepo: {
      findUnique: vi.fn(),
      update: vi.fn(),
      updateMany: vi.fn().mockResolvedValue({ count: 1 }),
      upsert: vi.fn().mockResolvedValue({ id: "repo-1" }),
      create: vi.fn(),
    },
    mockPrismaPR: {
      findUnique: vi.fn().mockResolvedValue(null),
      updateMany: vi.fn().mockResolvedValue({ count: 1 }),
      upsert: vi.fn().mockResolvedValue({ id: "pr-1", number: 101 }),
    },
    mockPrismaAuditLog: {
      create: vi.fn().mockResolvedValue({ id: "audit-1" }),
    },
    mockPrismaAccount: {
      findFirst: vi.fn().mockResolvedValue({ userId: "user-1" }),
    },
    mockPrismaWebhookEvent: {
      findUnique: vi.fn().mockResolvedValue(null),
      upsert: vi.fn().mockResolvedValue({ id: "we-1" }),
      deleteMany: vi.fn().mockResolvedValue({ count: 1 }),
    },
    mockPrismaTransaction: vi.fn(async (ops: Promise<unknown>[]) => Promise.all(ops)),
  };
});

vi.mock("bullmq", () => ({
  Worker: vi.fn().mockImplementation(function (this: any) {
    this.on = vi.fn();
  }),
  Queue: vi.fn().mockImplementation(function (this: any) {
    this.add = vi.fn();
  }),
  DelayedError: class DelayedError extends Error {},
}));

vi.mock("./redis", () => ({
  redis: {
    set: vi.fn().mockResolvedValue("OK"),
    get: vi.fn().mockResolvedValue(null),
    del: vi.fn().mockResolvedValue(1),
  },
}));

vi.mock("./lock", () => ({
  acquireLock: vi.fn().mockResolvedValue("lock-token-fixture"),
  releaseLock: vi.fn().mockResolvedValue(true),
  startLockHeartbeat: vi.fn().mockReturnValue({
    stop: vi.fn(),
    isLost: vi.fn().mockReturnValue(false),
  }),
}));

vi.mock("./in-flight-scans", () => ({
  registerInFlightScan: vi.fn(),
  unregisterInFlightScan: vi.fn(),
  getInFlightScans: vi.fn().mockReturnValue([]),
}));

vi.mock("./installation-scan-capacity", () => ({
  acquireInstallationScanSlot: mockAcquireSlot,
}));

vi.mock("@/lib/queue/scanQueue", () => ({
  addScanJob: vi.fn().mockResolvedValue(undefined),
  enqueueScanJob: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("@/lib/sbom/pull-request-manifests", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/sbom/pull-request-manifests")>();
  return {
    ...actual,
    handlePullRequestSynchronize: mockHandlePullRequestSynchronize,
  };
});

vi.mock("@/lib/webhooks/delivery-recorder", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/webhooks/delivery-recorder")>();
  return {
    ...actual,
    recordWebhookDelivery: mockRecordWebhookDelivery,
  };
});

vi.mock("../scanner/check-run", () => ({
  SCAN_CHECK_NAME: "SecureFlow Scan",
  postScanCheckRun: mockPostScanCheckRun,
  postScanErrorCheckRun: vi.fn().mockResolvedValue({}),
  postScanCancelledCheckRun: vi.fn().mockResolvedValue({}),
  postScanSkippedCheckRun: vi.fn().mockResolvedValue({}),
}));

vi.mock("@/lib/github/pull-request-files", () => ({
  fetchPullRequestFiles: mockFetchPullRequestFiles,
  formatCoverageNotice: vi.fn(),
}));

vi.mock("@/lib/github/app-auth", () => ({
  getGitHubAppCredentials: vi.fn().mockReturnValue({
    appId: "100001",
    privateKey: "dummy-private-key",
    Octokit: undefined,
  }),
  WebhookConfigurationError: class WebhookConfigurationError extends Error {},
}));

vi.mock("octokit", () => ({
  App: class MockApp {
    getInstallationOctokit = vi.fn().mockResolvedValue({
      rest: {
        checks: {
          create: vi.fn().mockResolvedValue({ data: { id: 501 } }),
          update: vi.fn().mockResolvedValue({ data: { id: 501 } }),
        },
        pulls: {
          get: vi.fn().mockResolvedValue({ data: { head: { sha: "a1b2c3d4" } } }),
        },
      },
    });
  },
}));

vi.mock("@/lib/armor/scanner", () => ({ scanner: {}, parseSecureFlowIgnore: vi.fn() }));
vi.mock("@/ai/flows/developer-receives-ai-security-explanations", () => ({
  developerReceivesAISecurityExplanations: vi.fn(),
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    repository: mockPrismaRepo,
    pullRequest: mockPrismaPR,
    auditLog: mockPrismaAuditLog,
    account: mockPrismaAccount,
    webhookEvent: mockPrismaWebhookEvent,
    $transaction: mockPrismaTransaction,
  },
}));

import {
  assertPullRequestContext,
  isForkPullRequest,
  payloadSchema,
  processWebhookJobData,
  selectRepositoryList,
} from "./worker";
import { clearAllArchivedPullRequestsForTest } from "@/lib/github/pull-request-archive";

const FIXTURES_DIR = path.resolve(__dirname, "../../app/api/webhooks/github/__fixtures__");

function loadFixture(name: string): Record<string, any> {
  return JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, name), "utf8"));
}

describe("Webhook Worker Routing with Sanitized GitHub Fixtures (#2541)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearAllArchivedPullRequestsForTest();
    mockPrismaWebhookEvent.findUnique.mockResolvedValue(null);
    mockPrismaAccount.findFirst.mockResolvedValue({ userId: "user-1" });
    mockPrismaRepo.findUnique.mockResolvedValue({
      id: "repo-1",
      fullName: "example-org/sample-app",
      owner: "example-org",
      isActive: false, // Stop cleanly after confirming routing & installation checks
    });
  });

  it("validates every JSON fixture against worker payloadSchema", () => {
    const files = fs.readdirSync(FIXTURES_DIR).filter((f) => f.endsWith(".json"));
    expect(files.length).toBeGreaterThanOrEqual(8);
    for (const file of files) {
      const result = payloadSchema.safeParse(loadFixture(file));
      expect(result.success).toBe(true);
    }
  });

  it.each([
    { file: "pull_request.opened.json", expectedSync: false, expectedNumber: 101 },
    { file: "pull_request.fork.opened.json", expectedSync: false, expectedNumber: 102 },
    { file: "pull_request.synchronize.json", expectedSync: true, expectedNumber: 101 },
    { file: "pull_request.reopened.json", expectedSync: false, expectedNumber: 101 },
  ])(
    "routes scannable fixture $file into PR scan execution",
    async ({ file, expectedSync, expectedNumber }) => {
      const payload = loadFixture(file);
      const ctx = assertPullRequestContext(payload);
      expect(ctx.ownerLogin).toBe("example-org");
      expect(ctx.repoName).toBe("sample-app");
      expect(ctx.prNumber).toBe(expectedNumber);
      expect(ctx.headSha).toBe(payload.pull_request.head.sha);

      await processWebhookJobData(
        {
          event: "pull_request",
          payload,
          deliveryId: `del-${file}`,
          correlationId: `corr-${file}`,
        },
        `job-${file}`,
      );

      expect(mockAcquireSlot).toHaveBeenCalledWith("920001");
      expect(mockReleaseSlot).toHaveBeenCalled();
      expect(mockPrismaRepo.findUnique).toHaveBeenCalled();
      if (expectedSync) {
        expect(mockHandlePullRequestSynchronize).toHaveBeenCalledTimes(1);
      } else {
        expect(mockHandlePullRequestSynchronize).not.toHaveBeenCalled();
      }
    },
  );

  it("identifies fork pull requests and prevents external fork senders from claiming unlinked repositories (#2597)", async () => {
    const sameRepoPayload = loadFixture("pull_request.opened.json");
    const forkPayload = loadFixture("pull_request.fork.opened.json");

    expect(isForkPullRequest(sameRepoPayload)).toBe(false);
    expect(isForkPullRequest(forkPayload)).toBe(true);

    // Simulate unlinked repository + an external fork sender who happens to have a GitHub account row
    mockPrismaRepo.findUnique.mockResolvedValueOnce(null);
    mockPrismaAccount.findFirst.mockResolvedValueOnce({ userId: "external-fork-user" });

    await processWebhookJobData(
      {
        event: "pull_request",
        payload: forkPayload,
        deliveryId: "del-fork-unlinked",
        correlationId: "corr-fork-unlinked",
      },
      "job-fork-unlinked",
    );

    expect(mockPrismaRepo.create).not.toHaveBeenCalled();
  });

  it("routes pull_request.closed.json to metadata update without running PR scan", async () => {
    const payload = loadFixture("pull_request.closed.json");

    await processWebhookJobData(
      {
        event: "pull_request",
        payload,
        deliveryId: "del-pr-closed",
        correlationId: "corr-pr-closed",
      },
      "job-pr-closed",
    );

    expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
      expect.objectContaining({
        deliveryId: "del-pr-closed",
        eventType: "pull_request",
        action: "closed",
        reasonCode: "METADATA_ONLY",
      }),
    );
    expect(mockPrismaPR.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { githubId: BigInt(930001) },
        data: expect.objectContaining({ state: "MERGED" }),
      }),
    );
    expect(mockAcquireSlot).not.toHaveBeenCalled();
    expect(mockHandlePullRequestSynchronize).not.toHaveBeenCalled();
  });

  it("blocks subsequent scan, comment, and check-run updates after a PR is closed (#2605)", async () => {
    const closedPayload = loadFixture("pull_request.closed.json");
    await processWebhookJobData(
      {
        event: "pull_request",
        payload: closedPayload,
        deliveryId: "del-close-first",
        correlationId: "corr-close-first",
      },
      "job-close-first",
    );

    const syncAfterClose = {
      ...loadFixture("pull_request.synchronize.json"),
      pull_request: {
        ...loadFixture("pull_request.synchronize.json").pull_request,
        id: closedPayload.pull_request.id,
        number: closedPayload.pull_request.number,
      },
      repository: closedPayload.repository,
    };

    await processWebhookJobData(
      {
        event: "pull_request",
        payload: syncAfterClose,
        deliveryId: "del-sync-after-close",
        correlationId: "corr-sync-after-close",
      },
      "job-sync-after-close",
    );

    expect(mockPostScanCheckRun).not.toHaveBeenCalled();
    expect(mockHandlePullRequestSynchronize).not.toHaveBeenCalled();
  });

  it.each(["labeled", "unknown_future_action"])(
    "ignores unknown pull_request action %s cleanly without errors",
    async (actionName) => {
      const base =
        actionName === "labeled"
          ? loadFixture("pull_request.unknown-action.json")
          : { ...loadFixture("pull_request.opened.json"), action: actionName };

      await expect(
        processWebhookJobData(
          {
            event: "pull_request",
            payload: base,
            deliveryId: `del-pr-${actionName}`,
            correlationId: `corr-pr-${actionName}`,
          },
          `job-pr-${actionName}`,
        ),
      ).resolves.toBeUndefined();

      expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          deliveryId: `del-pr-${actionName}`,
          eventType: "pull_request",
          action: actionName,
          outcome: "ignored",
          reasonCode: "UNTRACKED_ACTION",
        }),
      );
      expect(mockPrismaPR.updateMany).not.toHaveBeenCalled();
      expect(mockAcquireSlot).not.toHaveBeenCalled();
      expect(mockHandlePullRequestSynchronize).not.toHaveBeenCalled();
    },
  );

  it("routes installation.created.json to repository linking", async () => {
    const payload = loadFixture("installation.created.json");
    const selection = selectRepositoryList("installation", payload.action, payload);
    expect(selection.intent).toBe("add");
    expect(selection.repositories).toHaveLength(2);

    await processWebhookJobData(
      {
        event: "installation",
        payload,
        deliveryId: "del-inst-created",
        correlationId: "corr-inst-created",
      },
      "job-inst-created",
    );

    expect(mockPrismaRepo.upsert).toHaveBeenCalledTimes(2);
    expect(mockPrismaAuditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "REPOSITORY ADDED",
          resource: "example-org/sample-app, example-org/sample-infra",
        }),
      }),
    );
  });

  it("routes installation.deleted.json to repository deactivation", async () => {
    const payload = loadFixture("installation.deleted.json");
    const selection = selectRepositoryList("installation", payload.action, payload);
    expect(selection.intent).toBe("remove");
    expect(selection.repositories).toHaveLength(1);

    await processWebhookJobData(
      {
        event: "installation",
        payload,
        deliveryId: "del-inst-deleted",
        correlationId: "corr-inst-deleted",
      },
      "job-inst-deleted",
    );

    expect(mockPrismaRepo.updateMany).toHaveBeenCalledWith({
      where: { githubId: { in: [BigInt(910001)] } },
      data: { isActive: false },
    });
    expect(mockPrismaAuditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "REPOSITORY REMOVED",
          resource: "example-org/sample-app",
        }),
      }),
    );
  });

  it("ignores installation.unknown-action.json without errors or repository mutations", async () => {
    const payload = loadFixture("installation.unknown-action.json");
    const selection = selectRepositoryList("installation", payload.action, payload);
    expect(selection).toEqual({ intent: "ignore", repositories: [] });

    await expect(
      processWebhookJobData(
        {
          event: "installation",
          payload,
          deliveryId: "del-inst-unknown",
          correlationId: "corr-inst-unknown",
        },
        "job-inst-unknown",
      ),
    ).resolves.toBeUndefined();

    expect(mockPrismaRepo.upsert).not.toHaveBeenCalled();
    expect(mockPrismaRepo.updateMany).not.toHaveBeenCalled();
    expect(mockPrismaAuditLog.create).not.toHaveBeenCalled();
  });
});
