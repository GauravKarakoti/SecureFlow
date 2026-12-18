import { describe, it, expect, vi, beforeEach } from "vitest";
import { SECUREFLOW_COMMENT_MARKER } from "@/lib/github/sticky-comment";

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
vi.mock("@/lib/github/scan-report", () => ({
  DEFAULT_PR_COMMENT_FORMAT: "detailed",
  normalizePrCommentFormat: vi.fn().mockReturnValue("detailed"),
  renderScanReportSummary: vi.fn().mockReturnValue("summary report with HARDCODED_SECRET"),
  renderScanReportWithBaseOwners: vi.fn().mockResolvedValue("summary report with HARDCODED_SECRET"),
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
    explanation: "Hardcoded secret.",
    remediationSuggestions: "Move to env.",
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

describe("Worker commentOnClean behaviour (#2721)", () => {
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
      title: "feat: clean refactor",
      state: "open",
      head: { sha: "sha-head-1", ref: "feat/clean" },
      base: { ref: "main", sha: "sha-main" },
    },
  };

  function runWorkerScan() {
    return runPullRequestScan({
      job: { id: "job-1", attemptsMade: 0, opts: { attempts: 3 } } as any,
      payload: basePayload,
      pullRequest: basePayload.pull_request,
      repository: basePayload.repository,
      installation: basePayload.installation,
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
    mockRepoFindUnique.mockResolvedValue({
      id: "repo-1",
      userId: "user-1",
      fullName: "acme/service",
      owner: "acme",
      isActive: true,
      commentOnClean: null,
    });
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
      policyDecision: "PASS",
    });
  });

  it("posts a clean summary comment by default (commentOnClean unset / true)", async () => {
    mockLoadTrustedGateConfig.mockResolvedValue({
      blockOn: "CRITICAL",
      reviewOn: "HIGH",
    });

    await runWorkerScan();

    expect(mockUpdateCheck).toHaveBeenCalledWith(
      expect.objectContaining({
        check_run_id: 5001,
        status: "completed",
        conclusion: "success",
      }),
    );
    expect(mockCreateComment).toHaveBeenCalledTimes(1);
    expect(mockUpdateComment).toHaveBeenCalledTimes(1);
    const updatedBody = mockUpdateComment.mock.calls[0][0].body as string;
    expect(updatedBody).toContain("No security vulnerabilities");
  });

  it("updates only Check Run without creating any comment when commentOnClean is false and no earlier comment exists", async () => {
    mockLoadTrustedGateConfig.mockResolvedValue({
      blockOn: "CRITICAL",
      reviewOn: "HIGH",
      commentOnClean: false,
    });
    mockListComments.mockResolvedValue({ data: [] });

    await runWorkerScan();

    expect(mockUpdateCheck).toHaveBeenCalledWith(
      expect.objectContaining({
        check_run_id: 5001,
        status: "completed",
        conclusion: "success",
      }),
    );
    expect(mockCreateComment).not.toHaveBeenCalled();
    expect(mockUpdateComment).not.toHaveBeenCalled();
  });

  it("updates only Check Run on empty diff when commentOnClean is false and no earlier comment exists", async () => {
    mockLoadTrustedGateConfig.mockResolvedValue({
      blockOn: "CRITICAL",
      reviewOn: "HIGH",
      commentOnClean: false,
    });
    mockFetchPullRequestFiles.mockResolvedValue({
      files: [{ filename: "logo.png", status: "modified", patch: undefined }],
      fetched: 1,
      totalChanged: 1,
      unscannedFiles: [],
    });
    mockListComments.mockResolvedValue({ data: [] });

    await runWorkerScan();

    expect(mockUpdateCheck).toHaveBeenCalledWith(
      expect.objectContaining({
        check_run_id: 5001,
        status: "completed",
        conclusion: "neutral",
      }),
    );
    expect(mockCreateComment).not.toHaveBeenCalled();
    expect(mockUpdateComment).not.toHaveBeenCalled();
  });

  it("updates an earlier findings comment to show the clean result instead of leaving it stale when commentOnClean is false", async () => {
    mockLoadTrustedGateConfig.mockResolvedValue({
      blockOn: "CRITICAL",
      reviewOn: "HIGH",
      commentOnClean: false,
    });
    mockListComments.mockResolvedValue({
      data: [
        {
          id: 912,
          node_id: "node-912",
          body: `${SECUREFLOW_COMMENT_MARKER}\n### 🛡️ SecureFlow AI Security Report\nFound 1 CRITICAL issue`,
        },
      ],
    });

    await runWorkerScan();

    expect(mockCreateComment).not.toHaveBeenCalled();
    expect(mockUpdateComment).toHaveBeenCalledTimes(1);
    expect(mockUpdateComment).toHaveBeenCalledWith(
      expect.objectContaining({
        comment_id: 912,
        body: expect.stringContaining("No security vulnerabilities"),
      }),
    );
  });

  it("still posts a PR comment when vulnerabilities are found even if commentOnClean is false", async () => {
    mockLoadTrustedGateConfig.mockResolvedValue({
      blockOn: "CRITICAL",
      reviewOn: "HIGH",
      commentOnClean: false,
    });
    mockProcessScanJob.mockResolvedValue({
      findings: [
        {
          type: "HARDCODED_SECRET",
          severity: "CRITICAL",
          fileLocation: "src/config.ts:4",
          lineStart: 4,
          codeSnippet: "const key = 'REDACTED'",
          explanation: "Hardcoded secret",
          remediation: "Use environment variable",
          confidence: "HIGH",
        },
      ],
      scannedFiles: 1,
      policyDecision: "BLOCKED",
    });

    await runWorkerScan();

    expect(mockCreateComment).toHaveBeenCalledTimes(1);
    expect(mockCreateComment.mock.calls[0][0].body).toContain("HARDCODED_SECRET");
  });

  it("honours repository database commentOnClean=false override when .secureflow.json omits it", async () => {
    mockRepoFindUnique.mockResolvedValue({
      id: "repo-1",
      userId: "user-1",
      fullName: "acme/service",
      owner: "acme",
      isActive: true,
      commentOnClean: false,
    });
    mockLoadTrustedGateConfig.mockResolvedValue({
      blockOn: "CRITICAL",
      reviewOn: "HIGH",
    });
    mockListComments.mockResolvedValue({ data: [] });

    await runWorkerScan();

    expect(mockCreateComment).not.toHaveBeenCalled();
    expect(mockUpdateComment).not.toHaveBeenCalled();
    expect(mockUpdateCheck).toHaveBeenCalledWith(
      expect.objectContaining({
        status: "completed",
        conclusion: "success",
      }),
    );
  });
});
