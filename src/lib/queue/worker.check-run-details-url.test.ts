import { describe, it, expect, vi, beforeEach } from "vitest";

const {
  mockProcessScanJob,
  mockFetchPullRequestFiles,
  mockLoadTrustedGateConfig,
  mockRepoFindUnique,
  mockPullFindUnique,
  mockPullUpsert,
  mockScanResultCreate,
  mockUpdateCheck,
  mockCreateCheck,
} = vi.hoisted(() => ({
  mockProcessScanJob: vi.fn(),
  mockFetchPullRequestFiles: vi.fn(),
  mockLoadTrustedGateConfig: vi.fn(),
  mockRepoFindUnique: vi.fn(),
  mockPullFindUnique: vi.fn(),
  mockPullUpsert: vi.fn(),
  mockScanResultCreate: vi.fn(),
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
  renderScanReportSummary: vi.fn().mockReturnValue("summary"),
  renderScanReportWithBaseOwners: vi.fn().mockResolvedValue("summary"),
  renderCleanScanComment: vi.fn().mockReturnValue("No security vulnerabilities detected"),
  renderExcludedFilesSection: vi.fn().mockReturnValue(""),
  renderUnscannedFilesSection: vi.fn().mockReturnValue(""),
  loadPreviouslyNotifiedCriticalFingerprints: vi.fn().mockResolvedValue(new Set()),
  SECUREFLOW_COMMENT_MARKER: "<!-- secureflow-report -->",
}));
vi.mock("@/lib/github/sticky-comment", () => ({
  upsertSecureFlowComment: vi.fn().mockResolvedValue({ data: { id: 44 }, action: "created" }),
  formatScanMetadata: vi.fn().mockReturnValue(""),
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
          listComments: vi.fn().mockResolvedValue({ data: [] }),
          createComment: vi.fn().mockResolvedValue({ data: { id: 44 } }),
          updateComment: vi.fn().mockResolvedValue({ data: { id: 44 } }),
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
      findUnique: mockPullFindUnique,
      upsert: mockPullUpsert,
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

describe("Worker Check Run details_url population (#2720)", () => {
  const basePayload = {
    action: "opened",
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
      title: "feat: check details url",
      state: "open",
      head: { sha: "sha-head-1", ref: "feat/check" },
      base: { ref: "main", sha: "sha-main" },
    },
  };

  function runScan() {
    return runPullRequestScan({
      job: { id: "job-1", attemptsMade: 0, opts: { attempts: 3 } } as any,
      payload: basePayload,
      pullRequest: basePayload.pull_request,
      repository: basePayload.repository,
      installation: basePayload.installation,
      event: "pull_request",
      action: "opened",
      deliveryId: "del-1",
      correlationId: "corr-1",
      log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
      checkRunId: 5001,
    });
  }

  beforeEach(() => {
    vi.clearAllMocks();
    mockRepoFindUnique.mockResolvedValue({
      id: "repo-db-1",
      userId: "user-1",
      fullName: "acme/service",
      owner: "acme",
      isActive: true,
    });
    mockPullFindUnique.mockResolvedValue({ id: "pr-db-1" });
    mockPullUpsert.mockResolvedValue({ id: "pr-db-1" });
    mockScanResultCreate.mockResolvedValue({ id: "scan-db-99" });
    mockLoadTrustedGateConfig.mockResolvedValue({
      blockOn: "CRITICAL",
      reviewOn: "HIGH",
    });
    mockCreateCheck.mockResolvedValue({ data: { id: 5001 } });
    mockUpdateCheck.mockResolvedValue({ data: { id: 5001 } });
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

  it("sets details_url and summary footer to the persisted PR scan dashboard page", async () => {
    const prevUrl = process.env.NEXT_PUBLIC_APP_URL;
    process.env.NEXT_PUBLIC_APP_URL = "https://secureflow.example.com";
    try {
      await runScan();

      const updateCalls = mockUpdateCheck.mock.calls.map((c) => c[0]);
      expect(
        updateCalls.some(
          (c) => c.details_url === "https://secureflow.example.com/dashboard/pull-requests/pr-db-1",
        ),
      ).toBe(true);
      const finalUpdate = updateCalls[updateCalls.length - 1];
      expect(finalUpdate).toMatchObject({
        check_run_id: 5001,
        status: "completed",
        conclusion: "success",
        details_url: "https://secureflow.example.com/dashboard/scans/scan-db-99",
      });
      expect(finalUpdate.output.summary).toContain(
        "https://secureflow.example.com/dashboard/scans/scan-db-99",
      );
    } finally {
      if (prevUrl === undefined) delete process.env.NEXT_PUBLIC_APP_URL;
      else process.env.NEXT_PUBLIC_APP_URL = prevUrl;
    }
  });

  it("falls back cleanly with no details_url and no summary link when NEXT_PUBLIC_APP_URL is unset", async () => {
    const prevUrl = process.env.NEXT_PUBLIC_APP_URL;
    delete process.env.NEXT_PUBLIC_APP_URL;
    try {
      await runScan();

      const updateCalls = mockUpdateCheck.mock.calls.map((c) => c[0]);
      expect(updateCalls.length).toBeGreaterThan(0);
      for (const call of updateCalls) {
        expect("details_url" in call).toBe(false);
        expect(call.output.summary).not.toContain("View full scan details");
      }
    } finally {
      if (prevUrl !== undefined) process.env.NEXT_PUBLIC_APP_URL = prevUrl;
    }
  });
});
