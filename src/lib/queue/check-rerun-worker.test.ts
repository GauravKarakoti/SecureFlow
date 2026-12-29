vi.mock("@/lib/github/throttling", () => ({ ThrottledOctokit: class {} }));
import { describe, it, expect, vi, beforeEach } from "vitest";
import fs from "fs";
import path from "path";

const {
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
      findFirst: vi.fn().mockResolvedValue(null),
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
    handlePullRequestSynchronize: vi.fn().mockResolvedValue(undefined),
  };
});

vi.mock("@/lib/webhooks/delivery-recorder", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/webhooks/delivery-recorder")>();
  return {
    ...actual,
    recordWebhookDelivery: mockRecordWebhookDelivery,
  };
});

vi.mock("@/lib/github/scan-report", () => ({
  DEFAULT_PR_COMMENT_FORMAT: "detailed",
  normalizePrCommentFormat: (v: unknown) => (v === "compact" ? "compact" : "detailed"),
  renderScanReportSummary: vi.fn(() => ""),
  renderScanReportWithBaseOwners: vi.fn(async () => ""),
  renderCleanScanComment: vi.fn(() => ""),
  renderExcludedFilesSection: vi.fn(() => ""),
  renderUnscannedFilesSection: vi.fn(() => ""),
  loadPreviouslyNotifiedCriticalFingerprints: vi.fn(async () => new Set()),
  SECUREFLOW_COMMENT_MARKER: "<!-- secureflow-comment -->",
}));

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
          get: vi.fn().mockResolvedValue({
            data: { head: { sha: "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678" } },
          }),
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

import { payloadSchema, processWebhookJobData } from "./worker";
import { clearAllArchivedPullRequestsForTest } from "@/lib/github/pull-request-archive";

const FIXTURES_DIR = path.resolve(__dirname, "../../app/api/webhooks/github/__fixtures__");

function loadFixture(name: string): Record<string, any> {
  return JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, name), "utf8"));
}

describe("Webhook Worker Check Rerun Handling with Fixtures (#2726)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearAllArchivedPullRequestsForTest();
    mockPrismaWebhookEvent.findUnique.mockResolvedValue(null);
    mockPrismaAccount.findFirst.mockResolvedValue({ userId: "user-1" });
    mockPrismaRepo.findUnique.mockResolvedValue({
      id: "repo-1",
      fullName: "example-org/sample-app",
      owner: "example-org",
      isActive: false,
    });
  });

  it("validates check_run and check_suite fixtures against worker payloadSchema", () => {
    for (const file of [
      "check_run.rerequested.json",
      "check_run.requested_action.dismiss.json",
      "check_run.requested_action.create_issue.json",
      "check_run.foreign-app.json",
      "check_suite.rerequested.json",
      "check_suite.foreign-app.json",
    ]) {
      const result = payloadSchema.safeParse(loadFixture(file));
      expect(result.success).toBe(true);
    }
  });

  it.each([
    "check_run.requested_action.dismiss.json",
    "check_run.requested_action.create_issue.json",
  ])("handles check_run requested_action fixture %s without triggering PR rescan", async (file) => {
    const payload = loadFixture(file);
    await processWebhookJobData(
      {
        event: "check_run",
        payload,
        deliveryId: `del-req-action-${file}`,
        correlationId: `corr-req-action-${file}`,
      },
      `job-req-action-${file}`,
    );

    expect(mockAcquireSlot).toHaveBeenCalledWith("920001");
    expect(mockReleaseSlot).toHaveBeenCalled();
    expect(mockPostScanCheckRun).not.toHaveBeenCalled();
  });

  it.each([
    { event: "check_run", file: "check_run.rerequested.json" },
    { event: "check_suite", file: "check_suite.rerequested.json" },
  ])("routes $event fixture $file into PR rescan execution", async ({ event, file }) => {
    const payload = loadFixture(file);

    await processWebhookJobData(
      {
        event,
        payload,
        deliveryId: `del-worker-${file}`,
        correlationId: `corr-worker-${file}`,
      },
      `job-worker-${file}`,
    );

    expect(mockAcquireSlot).toHaveBeenCalledWith("920001");
    expect(mockReleaseSlot).toHaveBeenCalled();
    expect(mockPrismaRepo.findUnique).toHaveBeenCalled();
  });

  it.each([
    { event: "check_run", file: "check_run.foreign-app.json" },
    { event: "check_suite", file: "check_suite.foreign-app.json" },
  ])(
    "ignores foreign-app $event fixture $file without triggering a scan",
    async ({ event, file }) => {
      const payload = loadFixture(file);

      await processWebhookJobData(
        {
          event,
          payload,
          deliveryId: `del-worker-${file}`,
          correlationId: `corr-worker-${file}`,
        },
        `job-worker-${file}`,
      );

      expect(mockAcquireSlot).not.toHaveBeenCalled();
      expect(mockPostScanCheckRun).not.toHaveBeenCalled();
      expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          deliveryId: `del-worker-${file}`,
          eventType: event,
          action: "rerequested",
          outcome: "ignored",
          reasonCode: "FOREIGN_CHECK",
        }),
      );
    },
  );
});
