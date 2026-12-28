import { describe, it, expect, vi, beforeEach } from "vitest";
import { COMMIT_EMAIL_PRIVACY_RULE_ID } from "@/lib/github/commit-email-privacy";

const {
  mockProcessScanJob,
  mockFetchPullRequestFiles,
  mockLoadTrustedGateConfig,
  mockRepoFindUnique,
  mockListCommits,
  mockScanResultCreate,
  mockRenderScanReportWithBaseOwners,
  mockListComments,
  mockCreateComment,
  mockUpdateComment,
  mockUpdateCheck,
  mockCreateCheck,
  mockFetchCommitIdentities,
  mockInspectCommitEmails,
} = vi.hoisted(() => ({
  mockProcessScanJob: vi.fn(),
  mockFetchPullRequestFiles: vi.fn(),
  mockLoadTrustedGateConfig: vi.fn(),
  mockRepoFindUnique: vi.fn(),
  mockListCommits: vi.fn(),
  mockScanResultCreate: vi.fn(),
  mockRenderScanReportWithBaseOwners: vi.fn(),
  mockListComments: vi.fn(),
  mockCreateComment: vi.fn(),
  mockUpdateComment: vi.fn(),
  mockUpdateCheck: vi.fn(),
  mockCreateCheck: vi.fn(),
  mockFetchCommitIdentities: vi.fn(),
  mockInspectCommitEmails: vi.fn(),
}));

vi.mock("@/lib/github/throttling", () => ({
  ThrottledOctokit: class {},
  isGitHubApiRateLimitError: vi.fn().mockReturnValue(false),
}));
vi.mock("@/lib/github/commit-email-privacy", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/github/commit-email-privacy")>();
  return {
    ...actual,
    fetchPullRequestCommitIdentities: (
      ...args: Parameters<typeof actual.fetchPullRequestCommitIdentities>
    ) => {
      mockFetchCommitIdentities(...args);
      return actual.fetchPullRequestCommitIdentities(...args);
    },
    inspectCommitEmails: (...args: Parameters<typeof actual.inspectCommitEmails>) => {
      mockInspectCommitEmails(...args);
      return actual.inspectCommitEmails(...args);
    },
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
vi.mock("@/lib/github/scan-report", () => ({
  DEFAULT_PR_COMMENT_FORMAT: "detailed",
  normalizePrCommentFormat: vi.fn().mockReturnValue("detailed"),
  renderScanReportSummary: vi.fn().mockReturnValue("summary report"),
  renderScanReportWithBaseOwners: mockRenderScanReportWithBaseOwners,
  renderCleanScanComment: vi.fn().mockReturnValue("No security vulnerabilities detected"),
  renderExcludedFilesSection: vi.fn().mockReturnValue(""),
  renderUnscannedFilesSection: vi.fn().mockReturnValue(""),
  loadPreviouslyNotifiedCriticalFingerprints: vi.fn().mockResolvedValue(new Set()),
  SECUREFLOW_COMMENT_MARKER: "<!-- secureflow-report -->",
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
          listCommits: mockListCommits,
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
vi.mock("@/lib/limits/token-budget", () => ({
  getInstallationTokenBudgetStatus: vi.fn().mockResolvedValue({ exhausted: false }),
  formatBudgetExhaustedNotice: vi.fn(),
  recordInstallationTokenUsage: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("@/ai/flows/developer-receives-ai-security-explanations", () => ({
  developerReceivesAISecurityExplanations: vi.fn().mockResolvedValue({
    explanation: "AI explanation",
    remediationSuggestions: "AI fix",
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

describe("Worker commit email privacy check (#3001)", () => {
  function buildPayload(isPrivate: boolean) {
    return {
      action: "synchronize",
      installation: { id: 88 },
      repository: {
        id: 10,
        name: "service",
        full_name: "acme/service",
        private: isPrivate,
        owner: { login: "acme" },
      },
      pull_request: {
        id: 42,
        number: 7,
        title: "feat: change",
        state: "open",
        head: { sha: "sha-head-1", ref: "feat/change" },
        base: { ref: "main", sha: "sha-main" },
      },
    };
  }

  function runWorkerScan(isPrivate = false) {
    const payload = buildPayload(isPrivate);
    return runPullRequestScan({
      job: { id: "job-1", attemptsMade: 0, opts: { attempts: 3 } } as any,
      payload,
      pullRequest: payload.pull_request,
      repository: payload.repository,
      installation: payload.installation,
      event: "pull_request",
      action: "synchronize",
      deliveryId: "del-1",
      correlationId: "corr-1",
      log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
      checkRunId: 5001,
    });
  }

  beforeEach(() => {
    vi.clearAllMocks();
    mockLoadTrustedGateConfig.mockResolvedValue({});
    mockScanResultCreate.mockResolvedValue({ id: "scan-1" });
    mockRenderScanReportWithBaseOwners.mockResolvedValue("summary report");
    mockCreateCheck.mockResolvedValue({ data: { id: 5001 } });
    mockUpdateCheck.mockResolvedValue({ data: { id: 5001 } });
    mockListComments.mockResolvedValue({ data: [] });
    mockCreateComment.mockImplementation(async ({ body }: { body: string }) => ({
      data: { id: 700, body },
    }));
    mockUpdateComment.mockImplementation(
      async ({ comment_id, body }: { comment_id: number; body: string }) => ({
        data: { id: comment_id, body },
      }),
    );
    mockFetchPullRequestFiles.mockResolvedValue({
      files: [
        { filename: "src/ok.ts", status: "modified", patch: "@@ -1 +1 @@\n+const ok = 1;\n" },
      ],
      fetched: 1,
      totalChanged: 1,
      unscannedFiles: [],
    });
    mockProcessScanJob.mockResolvedValue({
      findings: [],
      scannedFiles: 1,
      reusedFromCache: false,
      yamlConfigErrors: [],
    });
  });

  it("does not inspect commit emails when opt-in setting is disabled", async () => {
    mockRepoFindUnique.mockResolvedValue({
      id: "repo-1",
      userId: "user-1",
      fullName: "acme/service",
      owner: "acme",
      isActive: true,
      commitEmailCheckEnabled: false,
      commitEmailAllowedDomains: [],
    });
    mockListCommits.mockResolvedValue({
      data: [{ sha: "abc1234", commit: { author: { email: "personal@gmail.com" } } }],
    });

    await runWorkerScan(false);

    expect(mockFetchCommitIdentities).not.toHaveBeenCalled();
    expect(mockInspectCommitEmails).not.toHaveBeenCalled();
    expect(mockRenderScanReportWithBaseOwners).not.toHaveBeenCalled();
  });

  it("skips private repositories by default even when opt-in is enabled", async () => {
    mockRepoFindUnique.mockResolvedValue({
      id: "repo-1",
      userId: "user-1",
      fullName: "acme/service",
      owner: "acme",
      isActive: true,
      commitEmailCheckEnabled: true,
      commitEmailAllowedDomains: [],
    });
    mockListCommits.mockResolvedValue({
      data: [{ sha: "abc1234", commit: { author: { email: "personal@gmail.com" } } }],
    });

    await runWorkerScan(true);

    expect(mockFetchCommitIdentities).not.toHaveBeenCalled();
    expect(mockInspectCommitEmails).not.toHaveBeenCalled();
    expect(mockRenderScanReportWithBaseOwners).not.toHaveBeenCalled();
  });

  it("flags personal commit emails on public repositories when opted in, while ignoring noreply and allowlisted domains", async () => {
    mockRepoFindUnique.mockResolvedValue({
      id: "repo-1",
      userId: "user-1",
      fullName: "acme/service",
      owner: "acme",
      isActive: true,
      commitEmailCheckEnabled: true,
      commitEmailAllowedDomains: ["acme.com"],
    });
    mockListCommits.mockResolvedValue({
      data: [
        {
          sha: "111aaaa",
          commit: {
            author: { email: "alice@acme.com" },
            committer: { email: "noreply@github.com" },
          },
        },
        {
          sha: "222bbbb",
          commit: {
            author: { email: "12345+bob@users.noreply.github.com" },
            committer: { email: "bob.personal@gmail.com" },
          },
        },
      ],
    });

    await runWorkerScan(false);

    expect(mockListCommits).toHaveBeenCalledTimes(1);
    expect(mockRenderScanReportWithBaseOwners).toHaveBeenCalledTimes(1);
    const reportInput = mockRenderScanReportWithBaseOwners.mock.calls[0]?.[2];
    expect(reportInput.findings).toHaveLength(1);
    expect(reportInput.findings[0].ruleId).toBe(COMMIT_EMAIL_PRIVACY_RULE_ID);
    expect(reportInput.findings[0].description).not.toContain("bob.personal@gmail.com");
    expect(reportInput.findings[0].remediation).toContain("users.noreply.github.com");
    expect(reportInput.findings[0].remediation).toContain("git commit --amend --reset-author");

    const scanCreateData = mockScanResultCreate.mock.calls[0]?.[0]?.data;
    expect(scanCreateData?.findings?.create).toHaveLength(1);
    expect(scanCreateData.findings.create[0].confidenceReason).toContain(
      COMMIT_EMAIL_PRIVACY_RULE_ID,
    );
    expect(scanCreateData.findings.create[0].remediation).toContain(
      "git commit --amend --reset-author",
    );
    expect(scanCreateData.findings.create[0].fileLocation).toContain("commit-metadata:");
  });
});
