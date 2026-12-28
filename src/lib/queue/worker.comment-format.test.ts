import { describe, it, expect, vi, beforeEach } from "vitest";

const {
  mockProcessScanJob,
  mockFetchPullRequestFiles,
  mockUpsertSecureFlowComment,
  mockPostSuggestedChangesReview,
  mockUserFindUnique,
  mockRepoFindUnique,
  mockScanResultCreate,
} = vi.hoisted(() => ({
  mockProcessScanJob: vi.fn(),
  mockFetchPullRequestFiles: vi.fn(),
  mockUpsertSecureFlowComment: vi.fn().mockResolvedValue({ data: { id: 901 } }),
  mockPostSuggestedChangesReview: vi.fn().mockResolvedValue({ success: true }),
  mockUserFindUnique: vi.fn(),
  mockRepoFindUnique: vi.fn(),
  mockScanResultCreate: vi.fn().mockResolvedValue({ id: "scan-res-1" }),
}));

vi.mock("@/lib/github/throttling", () => ({
  ThrottledOctokit: class {},
  isGitHubApiRateLimitError: vi.fn().mockReturnValue(false),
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
vi.mock("./redis", () => ({
  redis: {
    set: vi.fn().mockResolvedValue("OK"),
    get: vi.fn().mockResolvedValue(null),
    del: vi.fn(),
  },
}));
vi.mock("./lock", () => ({
  acquireLock: vi.fn().mockResolvedValue("lock-1"),
  releaseLock: vi.fn().mockResolvedValue(true),
  startLockHeartbeat: vi.fn().mockReturnValue({ stop: vi.fn(), lost: false }),
  ScanLeaseLostError: class ScanLeaseLostError extends Error {
    constructor() {
      super("lease lost");
      this.name = "ScanLeaseLostError";
    }
  },
}));
vi.mock("./in-flight-scans", () => ({
  registerInFlightScan: vi.fn(),
  unregisterInFlightScan: vi.fn(),
  getInFlightScans: vi.fn().mockReturnValue([]),
  recoverActiveScanJob: vi.fn(),
  ScanInterruptedError: class ScanInterruptedError extends Error {},
}));
vi.mock("./installation-scan-capacity", () => ({
  acquireInstallationScanSlot: vi.fn().mockResolvedValue(vi.fn().mockResolvedValue(undefined)),
}));
vi.mock("@/lib/scanner/scanEngine", () => ({
  processScanJob: mockProcessScanJob,
}));
vi.mock("@/lib/github/pull-request-files", () => ({
  fetchPullRequestFiles: mockFetchPullRequestFiles,
  formatCoverageNotice: vi.fn().mockReturnValue(undefined),
  isPullRequestFilesPaginationError: vi.fn().mockReturnValue(false),
}));
vi.mock("@/lib/scanner/gate-config", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/scanner/gate-config")>();
  return {
    ...actual,
    loadTrustedGateConfig: vi.fn().mockResolvedValue({
      gateBlockOn: ["CRITICAL"],
      gateReviewOn: ["HIGH"],
      minCommentConfidence: "LOW",
      skipDrafts: false,
      skipAuthors: [],
    }),
  };
});
vi.mock("@/lib/github/sticky-comment", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/github/sticky-comment")>();
  return {
    ...actual,
    upsertSecureFlowComment: mockUpsertSecureFlowComment,
    SECUREFLOW_COMMENT_MARKER: "<!-- secureflow-report -->",
  };
});
vi.mock("@/lib/github/suggested-changes", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/github/suggested-changes")>();
  return { ...actual, postSuggestedChangesReview: mockPostSuggestedChangesReview };
});
vi.mock("../scanner/check-run", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../scanner/check-run")>();
  return {
    ...actual,
    SCAN_CHECK_NAME: "SecureFlow Scan",
    postScanCheckRun: vi.fn().mockResolvedValue({ data: { id: 501 } }),
    postScanErrorCheckRun: vi.fn().mockResolvedValue({}),
    postScanCancelledCheckRun: vi.fn().mockResolvedValue({}),
    postScanSkippedCheckRun: vi.fn().mockResolvedValue({}),
  };
});
vi.mock("@/lib/github/app-auth", () => ({
  getGitHubAppCredentials: vi.fn().mockReturnValue({ appId: "123", privateKey: "key" }),
  WebhookConfigurationError: class extends Error {},
}));
vi.mock("octokit", () => ({
  App: class MockApp {
    getInstallationOctokit = vi.fn().mockResolvedValue({
      rest: {
        checks: { create: vi.fn().mockResolvedValue({ data: { id: 501 } }), update: vi.fn() },
        pulls: { get: vi.fn().mockResolvedValue({ data: { head: { sha: "abc123def456" } } }) },
        repos: { getContent: vi.fn().mockRejectedValue({ status: 404 }) },
        issues: { createComment: vi.fn(), updateComment: vi.fn() },
      },
    });
  },
}));
vi.mock("@/lib/github/code-scanning", () => ({
  uploadSarifAnalysis: vi.fn().mockResolvedValue({ status: "skipped", reason: "test" }),
  buildSarifDocument: vi.fn().mockReturnValue({}),
  pullRequestRef: vi.fn((n: number) => `refs/pull/${n}/merge`),
}));
vi.mock("@/lib/scanner/pull-request-head", () => ({
  assertLatestPullRequestHead: vi.fn().mockResolvedValue(undefined),
  getLatestPullRequestHeadSync: vi.fn().mockReturnValue(null),
  markSupersededPullRequestFindings: vi.fn().mockResolvedValue(undefined),
  SupersededScanError: class SupersededScanError extends Error {},
}));
vi.mock("@/lib/sbom/pull-request-manifests", () => ({
  handlePullRequestSynchronize: vi.fn().mockResolvedValue(undefined),
  shouldScanPullRequestManifests: vi.fn().mockReturnValue(false),
}));
vi.mock("@/lib/policies/policy-cache", () => ({
  getActivePoliciesForUser: vi.fn().mockResolvedValue([]),
}));
vi.mock("@/lib/findings/auto-resolve", () => ({
  autoResolveFixedFindings: vi.fn().mockResolvedValue({ resolvedCount: 0 }),
  syncFindingLifecycle: vi.fn().mockResolvedValue({}),
}));
vi.mock("@/lib/repositories/health-service", () => ({
  recalculateRepositoryGradeAfterScan: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("@/lib/limits/token-budget", () => ({
  getInstallationTokenBudgetStatus: vi
    .fn()
    .mockResolvedValue({ exhausted: false, budget: null, usedTokens: 0 }),
  formatBudgetExhaustedNotice: vi.fn(),
  recordInstallationTokenUsage: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("@/lib/integrations/slack", () => ({
  notifyHighSeverityFindings: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("@/lib/integrations/notification-dispatcher", () => ({
  notifyBlockedScan: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("@/lib/integrations/chat-webhook", () => ({
  dispatchCriticalChatAlert: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("@/lib/integrations/chat-alert-channels", () => ({
  dispatchScanChatAlerts: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("@/lib/webhooks/outbound-dispatcher", () => ({
  dispatchOutboundWebhooksForUser: vi.fn().mockResolvedValue(undefined),
  buildScanCompletedPayload: vi.fn(),
  buildScanBlockedPayload: vi.fn(),
  buildFindingCreatedPayload: vi.fn(),
}));
vi.mock("@/ai/flows/developer-receives-ai-security-explanations", () => ({
  developerReceivesAISecurityExplanations: vi.fn().mockResolvedValue({
    explanation: "Direct template interpolation:\n```ts\nconst sql = `SELECT *`;\n```",
    remediationSuggestions: "Use prepared queries:\n```ts\ndb.query('SELECT $1', [id]);\n```",
    promptInjectionSuspected: false,
  }),
}));
vi.mock("@/lib/webhooks/delivery-recorder", () => ({
  recordWebhookDelivery: vi.fn().mockResolvedValue(true),
  WEBHOOK_REASON_CODES: {
    SCANNED: "SCANNED",
    SCAN_FAILED: "SCAN_FAILED",
    SUPERSEDED_SCAN: "SUPERSEDED_SCAN",
    DRAFT_PR: "DRAFT_PR",
    LABEL_SKIPPED: "LABEL_SKIPPED",
    AUTHOR_SKIPPED: "AUTHOR_SKIPPED",
    REPO_DISABLED: "REPO_DISABLED",
    TOKEN_BUDGET_PAUSED: "TOKEN_BUDGET_PAUSED",
  },
}));
vi.mock("@/lib/prisma", () => ({
  default: {
    user: { findUnique: mockUserFindUnique },
    repository: { findUnique: mockRepoFindUnique, update: vi.fn() },
    pullRequest: {
      findFirst: vi.fn().mockResolvedValue(null),
      findUnique: vi.fn().mockResolvedValue(null),
      upsert: vi.fn().mockResolvedValue({ id: "pr-db-1" }),
      update: vi.fn(),
    },
    scanResult: {
      create: mockScanResultCreate,
      findFirst: vi.fn().mockResolvedValue(null),
      findMany: vi.fn().mockResolvedValue([]),
    },
    finding: {
      findMany: vi.fn().mockResolvedValue([]),
      createMany: vi.fn(),
      updateMany: vi.fn(),
    },
    findingTriage: { findMany: vi.fn().mockResolvedValue([]), updateMany: vi.fn() },
    suppressionRule: { findMany: vi.fn().mockResolvedValue([]) },
    installationSettings: { findUnique: vi.fn().mockResolvedValue(null) },
    auditLog: { create: vi.fn().mockResolvedValue({}) },
    scanJob: { findFirst: vi.fn().mockResolvedValue(null) },
    scanUsageMetric: { create: vi.fn() },
  },
}));

import { runPullRequestScan } from "./worker";

describe("Worker PR comment format routing (#2540)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockRepoFindUnique.mockResolvedValue({
      id: "repo-1",
      userId: "user-1",
      fullName: "example-org/sample-app",
      owner: "example-org",
      isActive: true,
    });
    mockFetchPullRequestFiles.mockResolvedValue({
      files: [
        {
          filename: "src/db.ts",
          status: "modified",
          patch: "@@ -1,2 +1,3 @@\n+const sql = `SELECT * FROM users WHERE id=${id}`;\n",
        },
      ],
      fetched: 1,
      totalChanged: 1,
      truncated: false,
      unscannedFiles: [],
    });
    mockProcessScanJob.mockResolvedValue({
      findings: [
        {
          type: "SQL Injection",
          severity: "HIGH",
          confidence: "HIGH",
          fileLocation: "src/db.ts",
          lineStart: 1,
          codeSnippet: "const sql = `SELECT * FROM users WHERE id=${id}`;",
          explanation: "Direct template interpolation:\n```ts\nconst sql = `SELECT *`;\n```",
          remediation: "Use prepared queries:\n```ts\ndb.query('SELECT $1', [id]);\n```",
        },
      ],
      suppressedCount: 0,
      expiredIgnoreRules: [],
      activePresets: [],
      defaultSkippedCount: 0,
    });
  });

  it("skips inline code suggestions and posts compact summary when user prefers compact", async () => {
    mockUserFindUnique.mockResolvedValue({ prCommentFormat: "compact" });

    await runPullRequestScan({
      job: { id: "job-c1", token: "tok", moveToDelayed: vi.fn() } as any,
      payload: {
        action: "opened",
        sender: { id: 900002 },
        pull_request: {
          id: 9001,
          number: 12,
          title: "Fix db query",
          state: "open",
          head: { sha: "abc123def456" },
          base: { ref: "main", sha: "base000" },
          user: { login: "octo-dev" },
          labels: [],
        },
      },
      pullRequest: {
        id: 9001,
        number: 12,
        title: "Fix db query",
        state: "open",
        head: { sha: "abc123def456" },
        base: { ref: "main", sha: "base000" },
        user: { login: "octo-dev" },
        labels: [],
      },
      repository: {
        id: 910001,
        name: "sample-app",
        full_name: "example-org/sample-app",
        owner: { login: "example-org" },
      },
      installation: { id: 920001 },
      event: "pull_request",
      action: "opened",
      deliveryId: "del-compact-1",
      correlationId: "corr-compact-1",
      log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    });

    expect(mockUserFindUnique).toHaveBeenCalledWith({
      where: { id: "user-1" },
      select: { prCommentFormat: true },
    });
    expect(mockPostSuggestedChangesReview).not.toHaveBeenCalled();

    const finalCommentCall = mockUpsertSecureFlowComment.mock.calls.at(-1)?.[1];
    expect(finalCommentCall?.body).toContain("| 🟠 High | 1 |");
    expect(finalCommentCall?.body).toContain("**Top finding:**");
    expect(finalCommentCall?.body).toContain("[View Full Report in Dashboard]");
    expect(finalCommentCall?.body).not.toContain("```");
    expect(finalCommentCall?.body).not.toContain("View Remediation Suggestions");
  });

  it("posts detailed report and inline suggestions by default", async () => {
    mockUserFindUnique.mockResolvedValue({ prCommentFormat: null });

    await runPullRequestScan({
      job: { id: "job-d1", token: "tok", moveToDelayed: vi.fn() } as any,
      payload: {
        action: "opened",
        sender: { id: 900002 },
        pull_request: {
          id: 9002,
          number: 13,
          title: "Fix db query detailed",
          state: "open",
          head: { sha: "abc123def456" },
          base: { ref: "main", sha: "base000" },
          user: { login: "octo-dev" },
          labels: [],
        },
      },
      pullRequest: {
        id: 9002,
        number: 13,
        title: "Fix db query detailed",
        state: "open",
        head: { sha: "abc123def456" },
        base: { ref: "main", sha: "base000" },
        user: { login: "octo-dev" },
        labels: [],
      },
      repository: {
        id: 910001,
        name: "sample-app",
        full_name: "example-org/sample-app",
        owner: { login: "example-org" },
      },
      installation: { id: 920001 },
      event: "pull_request",
      action: "opened",
      deliveryId: "del-detailed-1",
      correlationId: "corr-detailed-1",
      log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    });

    expect(mockPostSuggestedChangesReview).toHaveBeenCalledTimes(1);
    const finalCommentCall = mockUpsertSecureFlowComment.mock.calls.at(-1)?.[1];
    expect(finalCommentCall?.body).toContain("finding(s) are annotated inline");
    expect(finalCommentCall?.body).not.toContain("| 🟠 High | 1 |");
  });
});
