import { describe, it, expect, vi, beforeEach } from "vitest";

const {
  mockProcessScanJob,
  mockFetchPullRequestFiles,
  mockLoadTrustedGateConfig,
  mockRepoFindUnique,
  mockListComments,
  mockCreateComment,
  mockUpdateComment,
  mockUpdateCheck,
  mockCreateCheck,
  mockGetBudgetStatus,
  mockRecordUsage,
  mockAiExplanation,
} = vi.hoisted(() => ({
  mockProcessScanJob: vi.fn(),
  mockFetchPullRequestFiles: vi.fn(),
  mockLoadTrustedGateConfig: vi.fn(),
  mockRepoFindUnique: vi.fn(),
  mockListComments: vi.fn(),
  mockCreateComment: vi.fn(),
  mockUpdateComment: vi.fn(),
  mockUpdateCheck: vi.fn(),
  mockCreateCheck: vi.fn(),
  mockGetBudgetStatus: vi.fn(),
  mockRecordUsage: vi.fn(),
  mockAiExplanation: vi.fn(),
}));

vi.mock("@/lib/github/throttling", () => ({ ThrottledOctokit: class {} }));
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
  ScanLeaseLostError: class ScanLeaseLostError extends Error {},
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
    loadTrustedGateConfig: mockLoadTrustedGateConfig,
  };
});
vi.mock("@/lib/github/suggested-changes", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/github/suggested-changes")>();
  return {
    ...actual,
    postSuggestedChangesReview: vi.fn().mockResolvedValue({ success: false }),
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
        checks: {
          create: mockCreateCheck,
          update: mockUpdateCheck,
        },
        pulls: {
          get: vi.fn().mockResolvedValue({ data: { head: { sha: "sha-head-1" } } }),
        },
        repos: {
          getContent: vi.fn().mockRejectedValue({ status: 404 }),
        },
        issues: {
          listComments: mockListComments,
          createComment: mockCreateComment,
          updateComment: mockUpdateComment,
        },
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
vi.mock("@/lib/findings/secret-rotation", () => ({
  reopenReintroducedSecrets: vi.fn().mockResolvedValue(0),
}));
vi.mock("@/lib/repositories/health-service", () => ({
  recalculateRepositoryGradeAfterScan: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("@/lib/limits/token-budget", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/limits/token-budget")>();
  return {
    ...actual,
    getInstallationTokenBudgetStatus: mockGetBudgetStatus,
    recordInstallationTokenUsage: mockRecordUsage,
  };
});
vi.mock("@/ai/flows/developer-receives-ai-security-explanations", () => ({
  developerReceivesAISecurityExplanations: mockAiExplanation,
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
vi.mock("@/lib/audit/minimization", () => ({
  sanitizeAuditLogInput: (x: unknown) => x,
}));
vi.mock("@/lib/prisma", () => ({
  default: {
    user: { findUnique: vi.fn().mockResolvedValue({ prCommentFormat: "detailed" }) },
    repository: { findUnique: mockRepoFindUnique, update: vi.fn() },
    pullRequest: {
      findFirst: vi.fn().mockResolvedValue(null),
      findUnique: vi.fn().mockResolvedValue(null),
      upsert: vi.fn().mockResolvedValue({ id: "pr-db-1" }),
      update: vi.fn(),
    },
    scanResult: {
      create: vi.fn().mockResolvedValue({ id: "scan-1" }),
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

describe("Degraded Scan on Token Budget Exhaustion (#3203)", () => {
  const basePayload = {
    action: "synchronize",
    installation: { id: 88 },
    repository: {
      id: 10,
      name: "service",
      full_name: "acme/service",
      owner: { login: "acme" },
    },
    pull_request: {
      id: 42,
      number: 7,
      title: "feat: config update",
      state: "open",
      head: { sha: "sha-head-1", ref: "feat/config" },
      base: { ref: "main", sha: "sha-main" },
    },
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mockRepoFindUnique.mockResolvedValue({
      id: "repo-1",
      userId: "user-1",
      fullName: "acme/service",
      owner: "acme",
      isActive: true,
      commentOnClean: true,
    });
    mockLoadTrustedGateConfig.mockResolvedValue({
      gateBlockOn: "CRITICAL",
      gateReviewOn: "MEDIUM",
      commentOnClean: true,
    });
    mockFetchPullRequestFiles.mockResolvedValue({
      files: [{ filename: "src/app.ts", status: "modified", patch: "@@ -1 +1 @@\n+const a = 1;" }],
      coverage: { totalChangedFiles: 1, fetchedFiles: 1, skippedFiles: 0 },
      unscannedFiles: [],
    });
    mockListComments.mockResolvedValue({ data: [] });
    mockCreateComment.mockResolvedValue({ data: { id: 1 } });
    mockUpdateCheck.mockResolvedValue({ data: { id: 5001 } });
    mockCreateCheck.mockResolvedValue({ data: { id: 5001 } });
    mockRecordUsage.mockResolvedValue(undefined);
  });

  it("runs deterministic rules only, skips AI explanations, and explains AI skip in Check Run summary", async () => {
    mockGetBudgetStatus.mockResolvedValue({
      installationId: "88",
      monthKey: "2026-12",
      resetsAt: "2027-01-01T00:00:00.000Z",
      budget: 100_000,
      usedTokens: 105_000,
      remainingTokens: 0,
      percentUsed: 105,
      warningThresholdReached: true,
      exhausted: true,
      exhaustedAction: "DETERMINISTIC_ONLY",
      alert80SentThisMonth: true,
      alert100SentThisMonth: true,
    });

    mockProcessScanJob.mockResolvedValue({
      findings: [
        {
          id: "det-1",
          type: "SECRET",
          severity: "CRITICAL",
          description: "Hardcoded token detected by deterministic rule",
          remediation: "Move secret into environment variables.",
          fileLocation: "src/app.ts",
          lineStart: 1,
          fingerprint: "fp-det-1",
        },
      ],
      scannedFiles: 1,
      reusedFromCache: false,
      deterministicOnly: true,
      tokensUsed: { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
    });

    await runPullRequestScan({
      job: { id: "job-1", attemptsMade: 0, opts: { attempts: 3 } } as any,
      payload: basePayload,
      pullRequest: basePayload.pull_request,
      repository: basePayload.repository,
      installation: basePayload.installation,
      event: "pull_request",
      action: "synchronize",
      deliveryId: "del-degraded-1",
      correlationId: "corr-degraded-1",
      log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
      checkRunId: 5001,
    });

    // 1. Scan engine invoked with deterministicOnly=true
    expect(mockProcessScanJob).toHaveBeenCalledWith(
      expect.anything(),
      undefined,
      expect.objectContaining({ deterministicOnly: true }),
    );

    // 2. AI explanation flow is never called during degraded scan
    expect(mockAiExplanation).not.toHaveBeenCalled();

    // 3. No additional token usage recorded during degraded scan
    expect(mockRecordUsage).not.toHaveBeenCalled();

    // 4. Final completed Check Run summary states deterministic rules only & AI analysis skipped
    const completedCalls = mockUpdateCheck.mock.calls.filter(
      ([args]) => args?.status === "completed",
    );
    expect(completedCalls).toHaveLength(1);
    const checkCall = completedCalls[0][0];
    expect(checkCall.conclusion).toBe("failure");
    expect(checkCall.output.summary).toContain("deterministic security rules only");
    expect(checkCall.output.summary).toContain("skipped AI-powered inference and explanations");
  });
});
