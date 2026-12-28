import { describe, it, expect, vi, beforeEach } from "vitest";

const mocks = vi.hoisted(() => ({
  acquireLock: vi.fn(),
  releaseLock: vi.fn(),
  postScanCheckRun: vi.fn(),
  postScanErrorCheckRun: vi.fn(),
  postScanCancelledCheckRun: vi.fn(),
  postScanSkippedCheckRun: vi.fn(),
  upsertSecureFlowComment: vi.fn(),
  processScanJob: vi.fn(),
  fetchPullRequestFiles: vi.fn(),
  pullsGet: vi.fn(),
  recordWebhookDelivery: vi.fn(),
  scanResultCreate: vi.fn(),
  scanResultFindMany: vi.fn(),
  findingUpdateMany: vi.fn(),
  pullRequestUpsert: vi.fn(),
  reopenReintroducedSecrets: vi.fn().mockResolvedValue({ reopenedCount: 0 }),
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

vi.mock("./redis", () => ({ redis: { set: vi.fn(), get: vi.fn(async () => null) } }));

vi.mock("./lock", () => ({
  acquireLock: mocks.acquireLock,
  releaseLock: mocks.releaseLock,
  startLockHeartbeat: vi.fn(() => ({ stop: vi.fn(), lost: false })),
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

vi.mock("../scanner/check-run", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../scanner/check-run")>();
  return {
    ...actual,
    postScanCheckRun: mocks.postScanCheckRun,
    postScanErrorCheckRun: mocks.postScanErrorCheckRun,
    postScanCancelledCheckRun: mocks.postScanCancelledCheckRun,
    postScanSkippedCheckRun: mocks.postScanSkippedCheckRun,
  };
});

vi.mock("@/lib/scanner/scanEngine", () => ({
  processScanJob: mocks.processScanJob,
}));

vi.mock("@/lib/webhooks/delivery-recorder", () => ({
  recordWebhookDelivery: mocks.recordWebhookDelivery,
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

vi.mock("@/lib/scanner/gate-config", async () => {
  const actual = await vi.importActual<any>("@/lib/scanner/gate-config");
  return {
    ...actual,
    loadTrustedGateConfig: vi.fn().mockResolvedValue({
      gateBlockOn: ["CRITICAL"],
      gateReviewOn: ["HIGH"],
      minCommentConfidence: "LOW",
    }),
  };
});

vi.mock("@/lib/github/pull-request-files", () => ({
  fetchPullRequestFiles: mocks.fetchPullRequestFiles,
  formatCoverageNotice: vi.fn().mockReturnValue(undefined),
  isPullRequestFilesPaginationError: vi.fn().mockReturnValue(false),
}));

vi.mock("@/lib/github/sticky-comment", async () => {
  const actual = await vi.importActual<any>("@/lib/github/sticky-comment");
  return {
    ...actual,
    upsertSecureFlowComment: mocks.upsertSecureFlowComment,
    SECUREFLOW_COMMENT_MARKER: "<!-- secureflow-report -->",
  };
});

vi.mock("@/lib/github/app-auth", () => ({
  getGitHubAppCredentials: () => ({ appId: "123", privateKey: "dummy-key" }),
  WebhookConfigurationError: class WebhookConfigurationError extends Error {},
}));

vi.mock("octokit", () => ({
  App: class {
    getInstallationOctokit = vi.fn().mockResolvedValue({
      rest: {
        pulls: { get: mocks.pullsGet },
        issues: { createComment: vi.fn(), updateComment: vi.fn() },
        checks: { create: vi.fn(), update: vi.fn() },
      },
    });
  },
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    repository: {
      findUnique: vi.fn().mockResolvedValue({
        id: "repo-db-1",
        fullName: "acme/web",
        owner: "acme",
        userId: "user-1",
        isActive: true,
      }),
      update: vi.fn(),
    },
    pullRequest: {
      upsert: mocks.pullRequestUpsert,
      findFirst: vi.fn().mockResolvedValue(null),
    },
    scanResult: {
      create: mocks.scanResultCreate,
      findMany: mocks.scanResultFindMany,
    },
    finding: {
      updateMany: mocks.findingUpdateMany,
    },
    findingTriage: { findMany: vi.fn().mockResolvedValue([]) },
    auditLog: { create: vi.fn().mockResolvedValue({}) },
    user: { findUnique: vi.fn().mockResolvedValue(null) },
    scanJob: { findFirst: vi.fn().mockResolvedValue(null) },
    suppressionRule: { findMany: vi.fn().mockResolvedValue([]) },
  },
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
  reopenReintroducedSecrets: mocks.reopenReintroducedSecrets,
}));

vi.mock("@/lib/repositories/health-service", () => ({
  recalculateRepositoryGradeAfterScan: vi.fn().mockResolvedValue(undefined),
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

vi.mock("@/lib/limits/token-budget", () => ({
  getInstallationTokenBudgetStatus: vi
    .fn()
    .mockResolvedValue({ exhausted: false, budget: null, usedTokens: 0 }),
  formatBudgetExhaustedNotice: vi.fn(),
  recordInstallationTokenUsage: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("@/lib/github/code-scanning", () => ({
  uploadSarifAnalysis: vi.fn().mockResolvedValue({ status: "skipped", reason: "disabled" }),
  buildSarifDocument: vi.fn().mockReturnValue({ runs: [] }),
  pullRequestRef: vi.fn((n: number) => `refs/pull/${n}/merge`),
}));

vi.mock("@/ai/flows/developer-receives-ai-security-explanations", () => ({
  developerReceivesAISecurityExplanations: vi.fn().mockResolvedValue({
    explanation: "AI explanation",
    remediationSuggestions: "Fix it",
    promptInjectionSuspected: false,
  }),
}));

import { runPullRequestScan } from "./worker";
import {
  clearTrackedPullRequestHeads,
  recordLatestPullRequestHead,
  SUPERSEDED_SUPPRESSION_STATUS,
} from "@/lib/scanner/pull-request-head";

const makeParams = (headSha: string, deliveryId: string) => ({
  job: { id: `job-${deliveryId}`, token: `tok-${deliveryId}`, moveToDelayed: vi.fn() } as any,
  payload: { action: "synchronize", sender: { id: 1 } },
  pullRequest: {
    id: 505,
    number: 12,
    title: "Update handler",
    state: "open",
    head: { sha: headSha },
    base: { ref: "main", sha: "base-000" },
    user: { login: "alice" },
    labels: [],
  },
  repository: {
    id: 9001,
    full_name: "acme/web",
    name: "web",
    owner: { login: "acme" },
  },
  installation: { id: 77 },
  event: "pull_request",
  action: "synchronize",
  deliveryId,
  correlationId: `corr-${deliveryId}`,
  log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
});

describe("worker out-of-order synchronize scan fencing (#2507)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearTrackedPullRequestHeads();
    mocks.acquireLock.mockResolvedValue("lock-token-1");
    mocks.releaseLock.mockResolvedValue(true);
    mocks.pullRequestUpsert.mockResolvedValue({ id: "pr-db-1", prNumber: 12 });
    mocks.scanResultCreate.mockResolvedValue({ id: "scan-res-2" });
    mocks.scanResultFindMany.mockResolvedValue([]);
    mocks.findingUpdateMany.mockResolvedValue({ count: 0 });
    mocks.postScanCheckRun.mockResolvedValue({ data: { id: 500 } });
    mocks.upsertSecureFlowComment.mockResolvedValue({ data: { id: 700 } });
    mocks.fetchPullRequestFiles.mockResolvedValue({
      files: [
        { filename: "src/index.ts", status: "modified", patch: "@@ -1 +1 @@\n+const a = 1;" },
      ],
      fetched: 1,
      totalChanged: 1,
      truncated: false,
      unscannedFiles: [],
    });
  });

  it("stops an already-stale scan before invoking processScanJob (LLM)", async () => {
    await recordLatestPullRequestHead("acme/web", 12, "sha-2");
    mocks.pullsGet.mockResolvedValue({ data: { state: "open", head: { sha: "sha-2" } } });

    const result = await runPullRequestScan(makeParams("sha-1", "del-stale-1"));

    expect(result).toMatchObject({ superseded: true });
    expect(mocks.processScanJob).not.toHaveBeenCalled();
    expect(mocks.postScanCheckRun).not.toHaveBeenCalled();
    expect(mocks.upsertSecureFlowComment).not.toHaveBeenCalled();
    expect(mocks.scanResultCreate).not.toHaveBeenCalled();
    expect(mocks.recordWebhookDelivery).toHaveBeenCalledWith(
      expect.objectContaining({
        deliveryId: "del-stale-1",
        outcome: "ignored",
        reasonCode: "SUPERSEDED_SCAN",
      }),
    );
  });

  it("prevents an older out-of-order scan from overwriting the newest commit Check Run and PR comment, and marks stale findings SUPERSEDED", async () => {
    let releaseStaleScan!: (value: any) => void;
    const staleScanPromise = new Promise((resolve) => {
      releaseStaleScan = resolve;
    });

    let liveHead = "sha-1";
    mocks.pullsGet.mockImplementation(async () => ({
      data: { state: "open", head: { sha: liveHead } },
    }));

    // Scan 1 (sha-1) begins first and blocks inside processScanJob
    await recordLatestPullRequestHead("acme/web", 12, "sha-1");
    mocks.processScanJob.mockImplementationOnce(() => staleScanPromise);
    const run1 = runPullRequestScan(makeParams("sha-1", "del-1"));

    await vi.waitFor(() => {
      expect(mocks.processScanJob).toHaveBeenCalledTimes(1);
    });

    // Push sha-2 arrives and runs cleanly to completion while sha-1 was stalled
    liveHead = "sha-2";
    await recordLatestPullRequestHead("acme/web", 12, "sha-2");
    mocks.processScanJob.mockResolvedValueOnce({
      findings: [],
      reusedFromCache: false,
      scannedFiles: 1,
    });
    mocks.scanResultFindMany.mockResolvedValueOnce([{ id: "scan-old-sha-1", headSha: "sha-1" }]);
    mocks.findingUpdateMany.mockResolvedValueOnce({ count: 1 });

    const res2 = await runPullRequestScan(makeParams("sha-2", "del-2"));
    expect(res2.superseded).toBeUndefined();

    // Only sha-2 updated Check Run, PR comment, and persisted ScanResult + marked sha-1 findings SUPERSEDED
    expect(mocks.postScanCheckRun).toHaveBeenCalledTimes(1);
    expect(mocks.postScanCheckRun).toHaveBeenLastCalledWith(
      expect.anything(),
      expect.objectContaining({ headSha: "sha-2" }),
    );
    expect(mocks.scanResultCreate).toHaveBeenCalledTimes(1);
    // The worker checks for reintroduced secrets once, for the persisted scan only (#2466)
    expect(mocks.reopenReintroducedSecrets).toHaveBeenCalledTimes(1);
    expect(mocks.findingUpdateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          scanResultId: { in: ["scan-old-sha-1"] },
        }),
        data: { suppressionStatus: SUPERSEDED_SUPPRESSION_STATUS },
      }),
    );

    const commentCallsBeforeStaleResume = mocks.upsertSecureFlowComment.mock.calls.length;

    // Now scan 1 (sha-1) finishes its scan with a finding and attempts to resume
    releaseStaleScan({
      findings: [
        {
          type: "Secret",
          severity: "CRITICAL",
          description: "Old secret in sha-1",
          fileLocation: "src/index.ts",
          codeSnippet: "secret=123",
        },
      ],
      reusedFromCache: false,
      scannedFiles: 1,
    });

    const res1 = await run1;
    expect(res1).toMatchObject({ superseded: true });

    // Stale sha-1 never overwrote Check Run, never added any PR comment after sha-2, never posted error Check Run
    expect(mocks.postScanCheckRun).toHaveBeenCalledTimes(1);
    expect(mocks.upsertSecureFlowComment).toHaveBeenCalledTimes(commentCallsBeforeStaleResume);
    expect(mocks.postScanErrorCheckRun).not.toHaveBeenCalled();
    expect(mocks.scanResultCreate).toHaveBeenCalledTimes(1);
  });
});
