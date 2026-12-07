vi.mock("@/lib/github/throttling", () => ({ ThrottledOctokit: class {} }));
import { describe, it, expect, vi, beforeEach } from "vitest";

// Hoisted mock functions
const mockPostScanSkippedCheckRun = vi.hoisted(() => vi.fn().mockResolvedValue({}));
const mockRecordWebhookDelivery = vi.hoisted(() => vi.fn().mockResolvedValue(true));
const mockLoadTrustedGateConfig = vi.hoisted(() => vi.fn());
const mockFetchPullRequestFiles = vi.hoisted(() =>
  vi.fn().mockResolvedValue({ files: [], truncated: false, totalCount: 0 }),
);
const mockIssuesListEvents = vi.hoisted(() => vi.fn().mockResolvedValue({ data: [] }));

vi.mock("bullmq", () => ({
  Worker: vi.fn().mockImplementation(function (this: any) {
    this.on = vi.fn();
  }),
  Queue: vi.fn().mockImplementation(function (this: any) {
    this.add = vi.fn();
  }),
  DelayedError: class DelayedError extends Error {},
}));

vi.mock("./redis", () => ({ redis: { set: vi.fn() } }));
vi.mock("./lock", () => ({
  acquireLock: vi.fn().mockResolvedValue("lock-token-123"),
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

vi.mock("../scanner/check-run", () => ({
  postScanCheckRun: vi.fn().mockResolvedValue({}),
  postScanErrorCheckRun: vi.fn().mockResolvedValue({}),
  postScanCancelledCheckRun: vi.fn().mockResolvedValue({}),
  postScanSkippedCheckRun: mockPostScanSkippedCheckRun,
}));

vi.mock("@/lib/webhooks/delivery-recorder", () => ({
  recordWebhookDelivery: mockRecordWebhookDelivery,
  WEBHOOK_REASON_CODES: {
    DRAFT_PR: "DRAFT_PR",
    LABEL_SKIPPED: "LABEL_SKIPPED",
    AUTHOR_SKIPPED: "AUTHOR_SKIPPED",
    REPO_DISABLED: "REPO_DISABLED",
    SCANNED: "SCANNED",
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
  formatCoverageNotice: vi.fn(),
}));

vi.mock("@/lib/github/app-auth", () => ({
  getGitHubAppCredentials: vi.fn().mockReturnValue({
    appId: "123",
    privateKey: "dummy-key",
    Octokit: undefined,
  }),
  WebhookConfigurationError: class WebhookConfigurationError extends Error {},
}));

vi.mock("octokit", () => {
  return {
    App: class MockApp {
      getInstallationOctokit = vi.fn().mockResolvedValue({
        rest: {
          checks: {
            create: vi.fn().mockResolvedValue({ data: { id: 101 } }),
            update: vi.fn().mockResolvedValue({ data: { id: 101 } }),
          },
          issues: {
            listEvents: mockIssuesListEvents,
          },
        },
      });
    },
  };
});

vi.mock("@/lib/prisma", () => ({
  default: {
    repository: {
      findUnique: vi
        .fn()
        .mockResolvedValue({ id: "repo-1", fullName: "owner/repo", isActive: true }),
      update: vi.fn().mockResolvedValue({ id: "repo-1", fullName: "owner/repo", isActive: true }),
    },
    pullRequest: {
      updateMany: vi.fn().mockResolvedValue({ count: 1 }),
      upsert: vi.fn().mockResolvedValue({ id: "pr-1", number: 101 }),
    },
    auditLog: {
      create: vi.fn().mockResolvedValue({}),
    },
    account: {
      findFirst: vi.fn().mockResolvedValue(null),
    },
  },
}));

vi.mock("@/lib/sbom/pull-request-manifests", () => ({
  handlePullRequestSynchronize: vi.fn().mockResolvedValue(undefined),
  shouldScanPullRequestManifests: vi.fn().mockReturnValue(false),
}));

vi.mock("@/lib/github/sticky-comment", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/github/sticky-comment")>();
  return {
    ...actual,
    upsertSecureFlowComment: vi.fn().mockResolvedValue({}),
  };
});

import { runPullRequestScan } from "./worker";
import { classifyPullRequestAction } from "@/lib/github/pull-request-facts";
import prisma from "@/lib/prisma";

describe("Draft PR and Bot Author skipping (#1982)", () => {
  const defaultJob: any = { id: "job-1", token: "tok-1" };
  const defaultRepo = {
    id: 1,
    full_name: "owner/repo",
    owner: { login: "owner" },
    name: "repo",
  };
  const defaultInstallation = { id: 42 };
  const defaultLog = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe("Draft PR Skipping", () => {
    it("skips draft PR early when skipDrafts is configured as true", async () => {
      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
        skipDrafts: true,
      });

      const pullRequest = {
        id: 101,
        number: 101,
        draft: true,
        head: { sha: "head123" },
        base: { ref: "main" },
        user: { login: "developer-bob" },
      };

      const result = await runPullRequestScan({
        job: defaultJob,
        payload: { action: "opened", pull_request: pullRequest },
        pullRequest,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "opened",
        deliveryId: "del-draft-1",
        correlationId: "corr-1",
        log: defaultLog,
      });

      expect(mockPostScanSkippedCheckRun).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({
          owner: "owner",
          repo: "repo",
          headSha: "head123",
          reason: expect.stringContaining("skipDrafts is enabled"),
        }),
      );

      expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          deliveryId: "del-draft-1",
          outcome: "ignored",
          reasonCode: "DRAFT_PR",
        }),
      );

      expect(mockFetchPullRequestFiles).not.toHaveBeenCalled();
      expect(result).toEqual({ dbRepoId: "repo-1" });
    });

    it("does not skip draft PR when skipDrafts is not configured (behaviour unchanged)", async () => {
      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
        // skipDrafts undefined
      });

      const pullRequest = {
        id: 102,
        number: 102,
        draft: true,
        head: { sha: "head123" },
        base: { ref: "main" },
        user: { login: "developer-bob" },
      };

      await runPullRequestScan({
        job: defaultJob,
        payload: { action: "opened", pull_request: pullRequest },
        pullRequest,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "opened",
        deliveryId: "del-draft-2",
        correlationId: "corr-2",
        log: defaultLog,
      });

      expect(mockPostScanSkippedCheckRun).not.toHaveBeenCalled();
      expect(mockFetchPullRequestFiles).toHaveBeenCalled();
    });

    it("scans when draft PR is marked ready for review", async () => {
      expect(classifyPullRequestAction("ready_for_review")).toBe("scan");

      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
        skipDrafts: true,
      });

      // When ready_for_review is delivered, draft is false
      const pullRequest = {
        id: 103,
        number: 103,
        draft: false,
        head: { sha: "head123" },
        base: { ref: "main" },
        user: { login: "developer-bob" },
      };

      await runPullRequestScan({
        job: defaultJob,
        payload: { action: "ready_for_review", pull_request: pullRequest },
        pullRequest,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "ready_for_review",
        deliveryId: "del-draft-3",
        correlationId: "corr-3",
        log: defaultLog,
      });

      expect(mockPostScanSkippedCheckRun).not.toHaveBeenCalled();
      expect(mockFetchPullRequestFiles).toHaveBeenCalled();
    });
  });

  describe("Bot Author Skipping", () => {
    it("skips scan for author matching skipAuthors exact login", async () => {
      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
        skipAuthors: ["dependabot[bot]"],
      });

      const pullRequest = {
        id: 201,
        number: 201,
        draft: false,
        head: { sha: "head201" },
        base: { ref: "main" },
        user: { login: "dependabot[bot]" },
      };

      const result = await runPullRequestScan({
        job: defaultJob,
        payload: { action: "opened", pull_request: pullRequest },
        pullRequest,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "opened",
        deliveryId: "del-bot-1",
        correlationId: "corr-bot-1",
        log: defaultLog,
      });

      expect(mockPostScanSkippedCheckRun).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({
          reason: expect.stringContaining("Author @dependabot[bot] is excluded"),
        }),
      );

      expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          deliveryId: "del-bot-1",
          outcome: "ignored",
          reasonCode: "AUTHOR_SKIPPED",
        }),
      );

      expect(mockFetchPullRequestFiles).not.toHaveBeenCalled();
      expect(result).toEqual({ dbRepoId: "repo-1" });
    });

    it("skips scan for author matching wildcard pattern (e.g. *bot*)", async () => {
      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
        skipAuthors: ["*bot*"],
      });

      const pullRequest = {
        id: 202,
        number: 202,
        draft: false,
        head: { sha: "head202" },
        base: { ref: "main" },
        user: { login: "renovate-bot" },
      };

      await runPullRequestScan({
        job: defaultJob,
        payload: { action: "synchronize", pull_request: pullRequest },
        pullRequest,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "synchronize",
        deliveryId: "del-bot-2",
        correlationId: "corr-bot-2",
        log: defaultLog,
      });

      expect(mockPostScanSkippedCheckRun).toHaveBeenCalled();
      expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          reasonCode: "AUTHOR_SKIPPED",
        }),
      );
      expect(mockFetchPullRequestFiles).not.toHaveBeenCalled();
    });

    it("does not skip non-matching authors", async () => {
      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
        skipAuthors: ["dependabot[bot]", "renovate[bot]"],
      });

      const pullRequest = {
        id: 203,
        number: 203,
        draft: false,
        head: { sha: "head203" },
        base: { ref: "main" },
        user: { login: "alice-engineer" },
      };

      await runPullRequestScan({
        job: defaultJob,
        payload: { action: "opened", pull_request: pullRequest },
        pullRequest,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "opened",
        deliveryId: "del-human-1",
        correlationId: "corr-human-1",
        log: defaultLog,
      });

      expect(mockPostScanSkippedCheckRun).not.toHaveBeenCalled();
      expect(mockFetchPullRequestFiles).toHaveBeenCalled();
    });
  });

  describe("Label Skipping & Dashboard Per-Repo Overrides (#2369)", () => {
    it("skips PR carrying skip-secureflow label with a neutral check run and zero LLM/file fetch", async () => {
      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
      });

      const pullRequest = {
        id: 301,
        number: 301,
        draft: false,
        labels: [{ name: "documentation" }, { name: "skip-secureflow" }],
        head: { sha: "head301" },
        base: { ref: "main" },
        user: { login: "alice-engineer" },
      };

      const result = await runPullRequestScan({
        job: defaultJob,
        payload: { action: "opened", pull_request: pullRequest },
        pullRequest,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "opened",
        deliveryId: "del-label-1",
        correlationId: "corr-label-1",
        log: defaultLog,
      });

      expect(mockPostScanSkippedCheckRun).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({
          owner: "owner",
          repo: "repo",
          headSha: "head301",
          reason: expect.stringContaining("skip-secureflow"),
        }),
      );
      expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          deliveryId: "del-label-1",
          outcome: "ignored",
          reasonCode: "LABEL_SKIPPED",
        }),
      );
      expect(mockFetchPullRequestFiles).not.toHaveBeenCalled();
      expect(result).toEqual({ dbRepoId: "repo-1" });
    });

    it("triggers a scan when the skip-secureflow label is removed and a commit is pushed (synchronize)", async () => {
      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
      });

      const pullRequest = {
        id: 302,
        number: 302,
        draft: false,
        labels: [{ name: "enhancement" }],
        head: { sha: "head302" },
        base: { ref: "main" },
        user: { login: "alice-engineer" },
      };

      await runPullRequestScan({
        job: defaultJob,
        payload: { action: "synchronize", pull_request: pullRequest },
        pullRequest,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "synchronize",
        deliveryId: "del-label-removed",
        correlationId: "corr-label-removed",
        log: defaultLog,
      });

      expect(mockPostScanSkippedCheckRun).not.toHaveBeenCalled();
      expect(mockFetchPullRequestFiles).toHaveBeenCalled();
    });

    it("honours dashboard per-repository skipDrafts and skipLabelEnabled overrides", async () => {
      vi.mocked(prisma.repository.findUnique).mockResolvedValueOnce({
        id: "repo-1",
        fullName: "owner/repo",
        owner: "owner",
        isActive: true,
        skipDrafts: true,
        skipLabelEnabled: true,
        skipLabel: "skip-secureflow",
      } as never);
      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
      });

      const draftPr = {
        id: 303,
        number: 303,
        draft: true,
        head: { sha: "head303" },
        base: { ref: "main" },
        user: { login: "alice-engineer" },
      };

      await runPullRequestScan({
        job: defaultJob,
        payload: { action: "opened", pull_request: draftPr },
        pullRequest: draftPr,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "opened",
        deliveryId: "del-repo-draft",
        correlationId: "corr-repo-draft",
        log: defaultLog,
      });

      expect(mockPostScanSkippedCheckRun).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({ reason: expect.stringContaining("draft") }),
      );
      expect(mockFetchPullRequestFiles).not.toHaveBeenCalled();

      vi.clearAllMocks();
      vi.mocked(prisma.repository.findUnique).mockResolvedValueOnce({
        id: "repo-1",
        fullName: "owner/repo",
        owner: "owner",
        isActive: true,
        skipDrafts: false,
        skipLabelEnabled: false,
        skipLabel: "skip-secureflow",
      } as never);
      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
      });

      const labeledPr = {
        id: 304,
        number: 304,
        draft: false,
        labels: [{ name: "skip-secureflow" }],
        head: { sha: "head304" },
        base: { ref: "main" },
        user: { login: "alice-engineer" },
      };

      await runPullRequestScan({
        job: defaultJob,
        payload: { action: "opened", pull_request: labeledPr },
        pullRequest: labeledPr,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "opened",
        deliveryId: "del-repo-label-disabled",
        correlationId: "corr-repo-label-disabled",
        log: defaultLog,
      });

      expect(mockPostScanSkippedCheckRun).not.toHaveBeenCalled();
      expect(mockFetchPullRequestFiles).toHaveBeenCalled();
    });

    it("skips PR carrying secureflow-skip label, posts neutral check run, and writes Vault Log with label actor and timestamp (#2501)", async () => {
      vi.mocked(prisma.repository.findUnique).mockResolvedValueOnce({
        id: "repo-1",
        userId: "owner-user-1",
        fullName: "owner/repo",
        owner: "owner",
        isActive: true,
        skipLabelEnabled: true,
        skipLabel: "skip-secureflow",
      } as never);
      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
      });
      mockIssuesListEvents.mockResolvedValueOnce({
        data: [
          {
            event: "labeled",
            label: { name: "secureflow-skip" },
            actor: { login: "security-reviewer" },
            created_at: "2026-12-06T12:34:56Z",
          },
        ],
      });

      const labeledPr = {
        id: 305,
        number: 305,
        draft: false,
        labels: [{ name: "secureflow-skip" }],
        head: { sha: "head305" },
        base: { ref: "main" },
        user: { login: "pr-author" },
      };

      const result = await runPullRequestScan({
        job: defaultJob,
        payload: {
          action: "synchronize",
          sender: { login: "pusher-bot" },
          pull_request: labeledPr,
        },
        pullRequest: labeledPr,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "synchronize",
        deliveryId: "del-secureflow-skip",
        correlationId: "corr-secureflow-skip",
        log: defaultLog,
      });

      expect(result).toEqual({ dbRepoId: "repo-1" });
      expect(mockFetchPullRequestFiles).not.toHaveBeenCalled();
      expect(mockPostScanSkippedCheckRun).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({
          owner: "owner",
          repo: "repo",
          headSha: "head305",
          reason: expect.stringContaining("secureflow-skip"),
        }),
      );
      expect(prisma.auditLog.create).toHaveBeenCalledWith({
        data: expect.objectContaining({
          userId: "owner-user-1",
          action: "PR SCAN SKIPPED (LABEL BYPASS)",
          resource: "owner/repo#305",
          decision: "SKIPPED",
          timestamp: expect.any(Date),
          metadata: expect.objectContaining({
            label: "secureflow-skip",
            actor: "security-reviewer",
            labelAppliedBy: "security-reviewer",
            labelAppliedAt: "2026-12-06T12:34:56Z",
            skippedAt: expect.any(String),
          }),
        }),
      });
    });

    it("records Vault Log entry with actor and timestamp when skipping a draft PR (#2501)", async () => {
      vi.mocked(prisma.repository.findUnique).mockResolvedValueOnce({
        id: "repo-1",
        userId: "owner-user-1",
        fullName: "owner/repo",
        owner: "owner",
        isActive: true,
        skipDrafts: true,
      } as never);
      mockLoadTrustedGateConfig.mockResolvedValueOnce({
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
      });

      const draftPr = {
        id: 306,
        number: 306,
        draft: true,
        head: { sha: "head306" },
        base: { ref: "main" },
        user: { login: "draft-author" },
      };

      await runPullRequestScan({
        job: defaultJob,
        payload: {
          action: "opened",
          sender: { login: "draft-author" },
          pull_request: draftPr,
        },
        pullRequest: draftPr,
        repository: defaultRepo,
        installation: defaultInstallation,
        event: "pull_request",
        action: "opened",
        deliveryId: "del-draft-audit",
        correlationId: "corr-draft-audit",
        log: defaultLog,
      });

      expect(mockPostScanSkippedCheckRun).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({
          reason: expect.stringContaining("draft"),
        }),
      );
      expect(prisma.auditLog.create).toHaveBeenCalledWith({
        data: expect.objectContaining({
          userId: "owner-user-1",
          action: "PR SCAN SKIPPED (DRAFT)",
          resource: "owner/repo#306",
          decision: "SKIPPED",
          timestamp: expect.any(Date),
          metadata: expect.objectContaining({
            actor: "draft-author",
            isDraft: true,
            skippedAt: expect.any(String),
          }),
        }),
      });
    });
  });
});
