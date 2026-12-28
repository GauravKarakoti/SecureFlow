import { describe, it, expect, vi, beforeEach } from "vitest";

const {
  mockCreateCheck,
  mockUpdateCheck,
  mockListFiles,
  mockProcessScanJob,
  mockLoadTrustedGateConfig,
  mockUpsertSecureFlowComment,
} = vi.hoisted(() => ({
  mockCreateCheck: vi.fn().mockResolvedValue({ data: { id: 9100 } }),
  mockUpdateCheck: vi.fn().mockResolvedValue({ data: { id: 9100 } }),
  mockListFiles: vi.fn(),
  mockProcessScanJob: vi.fn(),
  mockLoadTrustedGateConfig: vi.fn(),
  mockUpsertSecureFlowComment: vi.fn().mockResolvedValue({ data: { id: 77 } }),
}));

vi.mock("bullmq", () => ({
  Worker: vi.fn().mockImplementation(function (this: Record<string, unknown>) {
    this.on = vi.fn();
  }),
  Queue: vi.fn().mockImplementation(function (this: Record<string, unknown>) {
    this.add = vi.fn();
  }),
  DelayedError: class DelayedError extends Error {},
}));

vi.mock("./redis", () => ({
  redis: { set: vi.fn().mockResolvedValue("OK"), del: vi.fn(), eval: vi.fn().mockResolvedValue(1) },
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

vi.mock("@/lib/prisma", () => ({
  default: {
    repository: { findUnique: vi.fn().mockResolvedValue(null), update: vi.fn() },
    account: { findFirst: vi.fn().mockResolvedValue(null) },
    auditLog: { create: vi.fn() },
    installationSettings: { findUnique: vi.fn().mockResolvedValue(null) },
    webhookDelivery: { upsert: vi.fn(), create: vi.fn() },
  },
}));

vi.mock("@/lib/webhooks/delivery-recorder", () => ({
  recordWebhookDelivery: vi.fn().mockResolvedValue(undefined),
  WEBHOOK_REASON_CODES: {
    SCANNED: "SCANNED",
    SCAN_FAILED: "SCAN_FAILED",
  },
}));

vi.mock("@/lib/github/app-auth", () => ({
  getGitHubAppCredentials: vi.fn().mockReturnValue({
    appId: "123",
    privateKey: "key",
    Octokit: undefined,
  }),
  WebhookConfigurationError: class WebhookConfigurationError extends Error {},
}));

vi.mock("octokit", () => ({
  Octokit: class MockOctokit {
    static plugin() {
      return this;
    }
  },
  App: class MockApp {
    getInstallationOctokit = vi.fn().mockResolvedValue({
      paginate: { iterator: vi.fn() },
      rest: {
        checks: {
          create: mockCreateCheck,
          update: mockUpdateCheck,
        },
        pulls: {
          listFiles: mockListFiles,
        },
        issues: {
          createComment: vi.fn().mockResolvedValue({ data: { id: 77 } }),
          updateComment: vi.fn().mockResolvedValue({ data: { id: 77 } }),
        },
      },
    });
  },
}));

vi.mock("@/lib/scanner/gate-config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/scanner/gate-config")>(
    "@/lib/scanner/gate-config",
  );
  return {
    ...actual,
    loadTrustedGateConfig: mockLoadTrustedGateConfig,
  };
});

vi.mock("@/lib/scanner/scanEngine", () => ({
  processScanJob: mockProcessScanJob,
}));

vi.mock("@/lib/github/sticky-comment", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/github/sticky-comment")>();
  return {
    ...actual,
    upsertSecureFlowComment: mockUpsertSecureFlowComment,
    formatScanMetadata: vi.fn().mockReturnValue(""),
  };
});

vi.mock("@/lib/limits/token-budget", () => ({
  getInstallationTokenBudgetStatus: vi.fn().mockResolvedValue({ exhausted: false }),
  formatBudgetExhaustedNotice: vi.fn(),
  recordInstallationTokenUsage: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("@/lib/sbom/pull-request-manifests", () => ({
  handlePullRequestSynchronize: vi.fn().mockResolvedValue(undefined),
  shouldScanPullRequestManifests: vi.fn().mockReturnValue(false),
}));

vi.mock("@/lib/audit/minimization", () => ({
  sanitizeAuditLogInput: (x: unknown) => x,
}));

vi.mock("@/ai/flows/developer-receives-ai-security-explanations", () => ({
  developerReceivesAISecurityExplanations: vi.fn().mockResolvedValue([]),
}));

import { runPullRequestScan } from "./worker";

function makePageFiles(count: number, offset: number) {
  return Array.from({ length: count }, (_, i) => ({
    filename: `src/file-${offset + i}.ts`,
    status: "modified",
    patch: `@@ -1 +1 @@\n+const v = ${offset + i};`,
  }));
}

describe("Worker PR files 3,000-limit & pagination failure reporting (#2596)", () => {
  const basePayload = {
    action: "opened",
    installation: { id: 77 },
    repository: {
      id: 1,
      name: "api",
      full_name: "acme/api",
      owner: { login: "acme" },
    },
    pull_request: {
      id: 99,
      number: 42,
      title: "chore: large monorepo refactor",
      state: "open",
      changed_files: 3300,
      head: { sha: "sha-pr-42", ref: "feat/large-pr" },
      base: { ref: "main", sha: "sha-main" },
    },
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mockLoadTrustedGateConfig.mockResolvedValue({
      blockOn: ["CRITICAL", "HIGH"],
      reviewOn: ["MEDIUM"],
      skipDrafts: false,
      skipAuthors: [],
    });
  });

  it("paginates up to 3,000 files and reports Partial Scan on both Check Run and PR comment", async () => {
    mockListFiles.mockImplementation(async (params: { page?: number }) => {
      const page = params.page ?? 1;
      if (page <= 30) {
        return { data: makePageFiles(100, (page - 1) * 100) };
      }
      return { data: [] };
    });

    mockProcessScanJob.mockResolvedValueOnce({
      findings: [],
      scannedFiles: 3000,
      policyDecision: "PASS",
    });

    await runPullRequestScan({
      job: { id: "job-3000", attemptsMade: 0, opts: { attempts: 3 } } as never,
      payload: basePayload,
      pullRequest: basePayload.pull_request,
      repository: basePayload.repository,
      installation: basePayload.installation,
      event: "pull_request",
      action: "opened",
      deliveryId: "del-3000",
      correlationId: "corr-3000",
      log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
      checkRunId: 9100,
    });

    expect(mockListFiles).toHaveBeenCalledTimes(30);
    expect(mockProcessScanJob).toHaveBeenCalledTimes(1);
    expect(mockProcessScanJob.mock.calls[0][0].fileChanges).toHaveLength(3000);

    const finalCheckCall = mockUpdateCheck.mock.calls[mockUpdateCheck.mock.calls.length - 1][0];
    expect(finalCheckCall.status).toBe("completed");
    expect(finalCheckCall.conclusion).toBe("neutral");
    expect(finalCheckCall.output.title).toContain("PARTIAL");
    expect(finalCheckCall.output.summary).toContain("Partial scan");
    expect(finalCheckCall.output.summary).toContain("3,000");
    expect(finalCheckCall.output.summary).toContain("3000 of 3300");

    const commentCalls = mockUpsertSecureFlowComment.mock.calls;
    const finalCommentBody = commentCalls[commentCalls.length - 1][1].body;
    expect(finalCommentBody).toContain("Partial scan");
    expect(finalCommentBody).toContain("3,000");
    expect(finalCommentBody).toContain("300 remaining file(s)");
  });

  it("reports exhausted pagination failures to both Check Run and PR comment", async () => {
    mockListFiles.mockImplementation(async (params: { page?: number }) => {
      if (params.page === 1) return { data: makePageFiles(100, 0) };
      const err = new Error("Upstream 503") as Error & { status?: number };
      err.status = 503;
      throw err;
    });

    await expect(
      runPullRequestScan({
        job: { id: "job-page-fail", attemptsMade: 2, opts: { attempts: 3 } } as never,
        payload: {
          ...basePayload,
          pull_request: { ...basePayload.pull_request, changed_files: 150 },
        },
        pullRequest: { ...basePayload.pull_request, changed_files: 150 },
        repository: basePayload.repository,
        installation: basePayload.installation,
        event: "pull_request",
        action: "opened",
        deliveryId: "del-fail",
        correlationId: "corr-fail",
        log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
        checkRunId: 9100,
      }),
    ).rejects.toThrow(/page 2 after 3 attempt/);

    const finalCheckCall = mockUpdateCheck.mock.calls[mockUpdateCheck.mock.calls.length - 1][0];
    expect(finalCheckCall.status).toBe("completed");
    expect(finalCheckCall.conclusion).toBe("failure");
    expect(finalCheckCall.output.summary).toContain("Failed to retrieve all pull request files");
    expect(finalCheckCall.output.summary).toContain("page 2");

    const commentCalls = mockUpsertSecureFlowComment.mock.calls;
    expect(commentCalls.length).toBeGreaterThanOrEqual(1);
    const errorCommentBody = commentCalls[commentCalls.length - 1][1].body;
    expect(errorCommentBody).toContain("Scan Incomplete");
    expect(errorCommentBody).toContain("page 2 after 3 attempt");
  });
});
