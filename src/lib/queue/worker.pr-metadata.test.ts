import { describe, it, expect, vi, beforeEach } from "vitest";

const {
  mockProcessScanJob,
  mockFetchPullRequestFiles,
  mockListCommits,
  mockCreateComment,
  mockUpdateComment,
  mockListComments,
  mockCreateCheck,
  mockUpdateCheck,
  mockScanResultCreate,
} = vi.hoisted(() => ({
  mockProcessScanJob: vi.fn(),
  mockFetchPullRequestFiles: vi.fn(),
  mockListCommits: vi.fn(),
  mockCreateComment: vi.fn(),
  mockUpdateComment: vi.fn(),
  mockListComments: vi.fn(),
  mockCreateCheck: vi.fn(),
  mockUpdateCheck: vi.fn(),
  mockScanResultCreate: vi.fn(),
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
    loadTrustedGateConfig: vi.fn().mockResolvedValue({
      blockOn: "CRITICAL",
      reviewOn: "HIGH",
      includeDefaults: true,
    }),
  };
});
vi.mock("@/lib/github/suggested-changes", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/github/suggested-changes")>();
  return {
    ...actual,
    postSuggestedChangesReview: vi.fn().mockResolvedValue({ success: false }),
  };
});
vi.mock("@/lib/github/pull-request-review", () => ({
  syncPullRequestCriticalReview: vi.fn().mockResolvedValue({ action: "skipped" }),
}));
vi.mock("@/lib/github/pull-request-labels", () => ({
  syncPullRequestStatusLabels: vi.fn().mockResolvedValue({ action: "skipped" }),
}));
vi.mock("@/lib/github/app-auth", () => ({
  getGitHubAppCredentials: vi.fn().mockReturnValue({ appId: "123", privateKey: "key" }),
  WebhookConfigurationError: class extends Error {},
}));
vi.mock("octokit", () => ({
  App: class MockApp {
    getInstallationOctokit = vi.fn().mockResolvedValue({
      rest: {
        checks: { create: mockCreateCheck, update: mockUpdateCheck },
        pulls: {
          get: vi.fn().mockResolvedValue({ data: { head: { sha: "sha-head-1" } } }),
          listCommits: mockListCommits,
        },
        repos: { getContent: vi.fn().mockRejectedValue({ status: 404 }) },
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
    METADATA_ONLY: "METADATA_ONLY",
    UNTRACKED_ACTION: "UNTRACKED_ACTION",
    DRAFT_PR: "DRAFT_PR",
    LABEL_SKIPPED: "LABEL_SKIPPED",
    AUTHOR_SKIPPED: "AUTHOR_SKIPPED",
    REPO_DISABLED: "REPO_DISABLED",
    TOKEN_BUDGET_PAUSED: "TOKEN_BUDGET_PAUSED",
  },
}));
vi.mock("@/lib/github/webhook-dedup", () => ({
  releaseWebhookDelivery: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("@/lib/prisma", () => ({
  default: {
    repository: {
      findFirst: vi.fn().mockResolvedValue({
        id: "repo-db-1",
        fullName: "acme/web",
        owner: "acme",
        isActive: true,
        userId: "user-1",
      }),
      findUnique: vi.fn().mockResolvedValue({
        id: "repo-db-1",
        fullName: "acme/web",
        owner: "acme",
        isActive: true,
        userId: "user-1",
      }),
      update: vi.fn().mockResolvedValue({
        id: "repo-db-1",
        fullName: "acme/web",
        owner: "acme",
        isActive: true,
        userId: "user-1",
      }),
    },
    pullRequest: {
      findFirst: vi.fn().mockResolvedValue(null),
      findUnique: vi.fn().mockResolvedValue(null),
      upsert: vi.fn().mockResolvedValue({ id: "pr-db-1" }),
      update: vi.fn().mockResolvedValue({ id: "pr-db-1" }),
      updateMany: vi.fn().mockResolvedValue({ count: 1 }),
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
    webhookEvent: {
      findUnique: vi.fn().mockResolvedValue(null),
      create: vi.fn().mockResolvedValue({ id: "we-1" }),
      upsert: vi.fn().mockResolvedValue({ id: "we-1" }),
    },
    webhookDelivery: {
      create: vi.fn().mockResolvedValue({}),
      upsert: vi.fn().mockResolvedValue({}),
    },
    scanJob: {
      findFirst: vi.fn().mockResolvedValue(null),
      updateMany: vi.fn().mockResolvedValue({ count: 0 }),
    },
    scanUsageMetric: { create: vi.fn().mockResolvedValue({}) },
    findingTriage: { findMany: vi.fn().mockResolvedValue([]) },
    auditLog: { create: vi.fn().mockResolvedValue({}) },
    policyTemplate: { findMany: vi.fn().mockResolvedValue([]) },
    suppressionRule: { findMany: vi.fn().mockResolvedValue([]) },
    installationSettings: { findUnique: vi.fn().mockResolvedValue(null) },
    user: { findUnique: vi.fn().mockResolvedValue({ prCommentFormat: "detailed" }) },
  },
}));

import { executeWebhookJob } from "./webhook-processor";
import prisma from "@/lib/prisma";

describe("PR metadata & commit message secret scanning in worker (#3002)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockFetchPullRequestFiles.mockResolvedValue({
      files: [{ filename: "README.md", status: "modified", patch: "@@ -1 +1 @@\n+hello" }],
      fetched: 1,
      totalChanged: 1,
      truncated: false,
    });
    mockListCommits.mockResolvedValue({ data: [] });
    mockListComments.mockResolvedValue({ data: [] });
    mockCreateComment.mockResolvedValue({ data: { id: 100 } });
    mockCreateCheck.mockResolvedValue({ data: { id: 200 } });
    mockUpdateCheck.mockResolvedValue({ data: { id: 200 } });
    mockScanResultCreate.mockResolvedValue({ id: "scan-1" });
    mockProcessScanJob.mockResolvedValue({
      findings: [],
      analyzedFilesCount: 1,
      excludedFiles: [],
      skippedFiles: [],
      reusedFromCache: false,
    });
  });

  it("flags tokens in PR description and commit messages without echoing secret values in comments", async () => {
    const descSecret = ["ghp_", "9876543210abcdefghijklmnopqrstuvwxyz"].join("");
    const commitSecret = ["AKIA", "Z9876543210ZYXWV"].join("");

    mockListCommits.mockResolvedValueOnce({
      data: [
        {
          sha: "deadbeef12345678",
          commit: { message: `chore: temporary debug\n\nKEY=${commitSecret}` },
        },
      ],
    });

    await executeWebhookJob({
      id: "job-1",
      data: {
        event: "pull_request",
        deliveryId: "deliv-1",
        payload: {
          action: "opened",
          installation: { id: 111 },
          repository: {
            id: 1,
            name: "web",
            full_name: "acme/web",
            owner: { login: "acme" },
          },
          pull_request: {
            id: 99,
            number: 42,
            title: "Docs update",
            body: `Reproduction token: ${descSecret}`,
            state: "open",
            head: { sha: "sha-head-1" },
            base: { ref: "main" },
            changed_files: 1,
            user: { login: "alice" },
          },
        },
      },
    } as any);

    expect(mockScanResultCreate).toHaveBeenCalledTimes(1);
    const persistedFindings = mockScanResultCreate.mock.calls[0]![0].data.findings.create;
    const locations = persistedFindings.map((f: any) => f.fileLocation);
    expect(locations).toContain("PR description");
    expect(locations).toContain("commit message (deadbee)");

    const commentCalls = [...mockCreateComment.mock.calls, ...mockUpdateComment.mock.calls];
    expect(commentCalls.length).toBeGreaterThan(0);
    const finalCommentBody = String(commentCalls[commentCalls.length - 1]![0].body);
    expect(finalCommentBody).toContain("PR description");
    expect(finalCommentBody).toContain("commit message (deadbee)");
    expect(finalCommentBody).not.toContain(descSecret);
    expect(finalCommentBody).not.toContain(commitSecret);

    expect(mockUpdateCheck).toHaveBeenCalledWith(
      expect.objectContaining({
        conclusion: "failure",
      }),
    );
  });

  it("triggers a rescan when pull_request action is edited and PR description gains a secret", async () => {
    const editedSecret = ["xoxb-", "123456789012-1234567890123-EditedSecretValue99"].join("");
    mockFetchPullRequestFiles.mockResolvedValue({
      files: [],
      fetched: 0,
      totalChanged: 0,
      truncated: false,
    });

    await executeWebhookJob({
      id: "job-edited-1",
      data: {
        event: "pull_request",
        deliveryId: "deliv-edited-1",
        payload: {
          action: "edited",
          installation: { id: 111 },
          repository: {
            id: 1,
            name: "web",
            full_name: "acme/web",
            owner: { login: "acme" },
          },
          pull_request: {
            id: 99,
            number: 42,
            title: "Clean title",
            body: `Edited description now has ${editedSecret}`,
            state: "open",
            head: { sha: "sha-head-1" },
            base: { ref: "main" },
            changed_files: 0,
            user: { login: "alice" },
          },
        },
      },
    } as any);

    expect((prisma as any).pullRequest.updateMany).toHaveBeenCalled();
    expect(mockScanResultCreate).toHaveBeenCalledTimes(1);
    const persistedFindings = mockScanResultCreate.mock.calls[0]![0].data.findings.create;
    expect(persistedFindings).toHaveLength(1);
    expect(persistedFindings[0].fileLocation).toBe("PR description");

    const commentCalls = [...mockCreateComment.mock.calls, ...mockUpdateComment.mock.calls];
    const finalCommentBody = String(commentCalls[commentCalls.length - 1]![0].body);
    expect(finalCommentBody).toContain("PR description");
    expect(finalCommentBody).not.toContain(editedSecret);
  });
});
