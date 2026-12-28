import { describe, it, expect, vi, beforeEach } from "vitest";

const {
  mockCreateCheck,
  mockUpdateCheck,
  mockFetchPullRequestFiles,
  mockProcessScanJob,
  mockLoadTrustedGateConfig,
} = vi.hoisted(() => ({
  mockCreateCheck: vi.fn().mockResolvedValue({ data: { id: 9001 } }),
  mockUpdateCheck: vi.fn().mockResolvedValue({ data: { id: 9001 } }),
  mockFetchPullRequestFiles: vi.fn(),
  mockProcessScanJob: vi.fn(),
  mockLoadTrustedGateConfig: vi.fn(),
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
      rest: {
        checks: {
          create: mockCreateCheck,
          update: mockUpdateCheck,
        },
        issues: {
          createComment: vi.fn().mockResolvedValue({ data: { id: 55 } }),
          updateComment: vi.fn().mockResolvedValue({ data: { id: 55 } }),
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

vi.mock("@/lib/github/pull-request-files", () => ({
  fetchPullRequestFiles: mockFetchPullRequestFiles,
  formatCoverageNotice: vi.fn().mockReturnValue(undefined),
  isPullRequestFilesPaginationError: vi.fn().mockReturnValue(false),
}));

vi.mock("@/lib/scanner/scanEngine", () => ({
  processScanJob: mockProcessScanJob,
}));

vi.mock("@/lib/github/sticky-comment", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/github/sticky-comment")>();
  return {
    ...actual,
    upsertSecureFlowComment: vi.fn().mockResolvedValue({ data: { id: 55 } }),
    formatScanMetadata: vi.fn().mockReturnValue(""),
  };
});

vi.mock("@/lib/github/scan-report", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/github/scan-report")>();
  return {
    ...actual,
    renderScanReportSummary: vi.fn().mockReturnValue("summary"),
    renderScanReportWithBaseOwners: vi.fn().mockResolvedValue("summary"),
    renderCleanScanComment: vi.fn().mockReturnValue("clean"),
    renderUnscannedFilesSection: vi.fn().mockReturnValue(""),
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

import { runPullRequestScan, postScanFailureCheck } from "./worker";

describe("Worker progressive Check Run lifecycle (#2553)", () => {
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
      number: 12,
      title: "feat: test check run",
      state: "open",
      head: { sha: "sha-pr-12", ref: "feat/branch" },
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

  it("updates pre-created Check Run through in_progress stages to completed success", async () => {
    mockFetchPullRequestFiles.mockResolvedValueOnce({
      files: [
        { filename: "src/app.ts", status: "modified", patch: "@@ -1,1 +1,2 @@\n+const x = 1;" },
      ],
      fetched: 1,
      totalChanged: 1,
      unscannedFiles: [],
    });
    mockProcessScanJob.mockResolvedValueOnce({
      findings: [],
      scannedFiles: 1,
      policyDecision: "PASS",
    });

    await runPullRequestScan({
      job: { id: "job-ok", attemptsMade: 0, opts: { attempts: 3 } } as any,
      payload: basePayload,
      pullRequest: basePayload.pull_request,
      repository: basePayload.repository,
      installation: basePayload.installation,
      event: "pull_request",
      action: "opened",
      deliveryId: "del-ok",
      correlationId: "corr-ok",
      log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
      checkRunId: 9001,
    });

    const statuses = mockUpdateCheck.mock.calls.map((c) => c[0].status);
    expect(statuses[0]).toBe("in_progress");
    expect(mockUpdateCheck.mock.calls[0][0].check_run_id).toBe(9001);
    expect(statuses[statuses.length - 1]).toBe("completed");
    expect(mockUpdateCheck.mock.calls[statuses.length - 1][0]).toMatchObject({
      check_run_id: 9001,
      status: "completed",
      conclusion: "success",
    });
    expect(mockCreateCheck).not.toHaveBeenCalled();
  });

  it("concludes existing Check Run with failure on terminal scan failure", async () => {
    mockFetchPullRequestFiles.mockResolvedValueOnce({
      files: [
        { filename: "src/app.ts", status: "modified", patch: "@@ -1,1 +1,2 @@\n+const x = 1;" },
      ],
      fetched: 1,
      totalChanged: 1,
      unscannedFiles: [],
    });
    mockProcessScanJob.mockRejectedValueOnce(new Error("Groq service unavailable"));

    await expect(
      runPullRequestScan({
        job: { id: "job-fail", attemptsMade: 2, opts: { attempts: 3 } } as any,
        payload: basePayload,
        pullRequest: basePayload.pull_request,
        repository: basePayload.repository,
        installation: basePayload.installation,
        event: "pull_request",
        action: "opened",
        deliveryId: "del-fail",
        correlationId: "corr-fail",
        log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
        checkRunId: 9001,
      }),
    ).rejects.toThrow("Groq service unavailable");

    const lastCall = mockUpdateCheck.mock.calls[mockUpdateCheck.mock.calls.length - 1][0];
    expect(lastCall).toMatchObject({
      check_run_id: 9001,
      status: "completed",
      conclusion: "failure",
      output: expect.objectContaining({
        title: "Scan could not complete",
      }),
    });
  });

  it("concludes existing Check Run with timed_out when a scan times out", async () => {
    mockFetchPullRequestFiles.mockResolvedValueOnce({
      files: [
        { filename: "src/app.ts", status: "modified", patch: "@@ -1,1 +1,2 @@\n+const x = 1;" },
      ],
      fetched: 1,
      totalChanged: 1,
      unscannedFiles: [],
    });
    const timeoutErr = Object.assign(new Error("Upstream request timed out"), {
      name: "TimeoutError",
    });
    mockProcessScanJob.mockRejectedValueOnce(timeoutErr);

    await expect(
      runPullRequestScan({
        job: { id: "job-to", attemptsMade: 2, opts: { attempts: 3 } } as any,
        payload: basePayload,
        pullRequest: basePayload.pull_request,
        repository: basePayload.repository,
        installation: basePayload.installation,
        event: "pull_request",
        action: "opened",
        deliveryId: "del-to",
        correlationId: "corr-to",
        log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
        checkRunId: 9001,
      }),
    ).rejects.toThrow("Upstream request timed out");

    const lastCall = mockUpdateCheck.mock.calls[mockUpdateCheck.mock.calls.length - 1][0];
    expect(lastCall).toMatchObject({
      check_run_id: 9001,
      status: "completed",
      conclusion: "timed_out",
      output: expect.objectContaining({
        title: "Scan timed out",
      }),
    });
  });

  it("postScanFailureCheck updates existing PR checkRunId for both failure and timeout errors", async () => {
    await postScanFailureCheck(
      {
        event: "pull_request",
        deliveryId: "del-p1",
        checkRunId: 9001,
        payload: basePayload,
      },
      "corr-p1",
      new Error("Unhandled failure"),
    );

    expect(mockUpdateCheck.mock.calls[0][0]).toMatchObject({
      check_run_id: 9001,
      status: "completed",
      conclusion: "failure",
    });

    await postScanFailureCheck(
      {
        event: "pull_request",
        deliveryId: "del-p2",
        checkRunId: 9001,
        payload: basePayload,
      },
      "corr-p2",
      Object.assign(new Error("Execution timed out"), { name: "TimeoutError" }),
    );

    expect(mockUpdateCheck.mock.calls[1][0]).toMatchObject({
      check_run_id: 9001,
      status: "completed",
      conclusion: "timed_out",
    });
  });
});
