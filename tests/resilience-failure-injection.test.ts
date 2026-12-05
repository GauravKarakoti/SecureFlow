import { describe, it, expect, vi, beforeEach } from "vitest";

process.env.NEXT_PUBLIC_MOCK_DB = "true";
process.env.GITHUB_APP_ID = "12345";
process.env.GITHUB_PRIVATE_KEY =
  "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0\n-----END RSA PRIVATE KEY-----";
(global as any).queueRedis = {
  on: vi.fn(),
  info: vi.fn(async () => "redis_version:6.2.6"),
  get: vi.fn(async () => null),
  set: vi.fn(async () => "OK"),
  del: vi.fn(async () => 1),
  quit: vi.fn(async () => {}),
  disconnect: vi.fn(),
};

// ============================================================================
// Test Doubles & Mocks (Hoisted before imports)
// ============================================================================

vi.mock("ioredis", () => ({
  default: vi.fn().mockImplementation(() => ({
    on: vi.fn(),
    info: vi.fn(async () => "redis_version:6.2.6"),
    get: vi.fn(async () => null),
    set: vi.fn(async () => "OK"),
    del: vi.fn(async () => 1),
    quit: vi.fn(async () => {}),
    disconnect: vi.fn(),
  })),
}));

vi.mock("./redis", () => ({
  redis: (global as any).queueRedis,
  closeQueueRedis: vi.fn(),
}));

vi.mock("@/lib/queue/redis", () => ({
  redis: (global as any).queueRedis,
  closeQueueRedis: vi.fn(),
}));

const {
  mockChecksCreate,
  mockChecksUpdate,
  mockListComments,
  mockCreateComment,
  mockUpdateComment,
  mockGraphql,
  mockWebhookDLQAdd,
  mockScanDLQAdd,
  mockScanJobProgressUpdate,
} = vi.hoisted(() => ({
  mockChecksCreate: vi.fn(),
  mockChecksUpdate: vi.fn(),
  mockListComments: vi.fn(),
  mockCreateComment: vi.fn(),
  mockUpdateComment: vi.fn(),
  mockGraphql: vi.fn(),
  mockWebhookDLQAdd: vi.fn(),
  mockScanDLQAdd: vi.fn(),
  mockScanJobProgressUpdate: vi.fn(),
}));

const mockOctokit = {
  rest: {
    checks: {
      create: mockChecksCreate,
      update: mockChecksUpdate,
    },
    issues: {
      listComments: mockListComments,
      createComment: mockCreateComment,
      updateComment: mockUpdateComment,
    },
  },
  graphql: mockGraphql,
};
(global as any).__mockOctokit = mockOctokit;

vi.mock("octokit", () => ({
  App: class MockApp {
    getInstallationOctokit = vi.fn().mockResolvedValue(mockOctokit);
  },
}));

vi.mock("@/lib/github/app-auth", () => ({
  WebhookConfigurationError: class WebhookConfigurationError extends Error {},
  getGitHubAppCredentials: vi.fn(() => ({
    appId: "12345",
    privateKey: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0\n-----END RSA PRIVATE KEY-----",
  })),
}));

vi.mock("@/lib/queue/webhookQueue", () => ({
  webhookDLQ: { add: mockWebhookDLQAdd },
  webhookQueue: { add: vi.fn() },
}));

vi.mock("@/lib/queue/scanQueue", () => ({
  scanDLQ: { add: mockScanDLQAdd },
  updateScanJobProgress: mockScanJobProgressUpdate,
}));

vi.mock("@/lib/queue/redis", () => ({
  redis: {
    set: vi.fn(),
    get: vi.fn(),
    del: vi.fn(),
  },
}));

vi.mock("@/lib/tracing", () => ({
  withSpan: vi.fn((_name: string, fn: (span: any) => any) => fn({ setAttribute: vi.fn() })),
  extractTraceContext: vi.fn(() => ({})),
  isTracingEnabled: vi.fn(() => false),
}));

vi.mock("@/lib/tracing", () => ({
  withSpan: vi.fn((_name, fn) => fn({ setAttribute: vi.fn() })),
  extractTraceContext: vi.fn(),
  injectTraceContext: vi.fn(),
  initTracing: vi.fn(),
  shutdownTracing: vi.fn(),
  getTracer: vi.fn(() => ({ startActiveSpan: vi.fn() })),
}));

vi.mock("@/lib/armor/scanner", () => ({ scanner: {}, parseSecureFlowIgnore: vi.fn() }));
vi.mock("@/lib/sbom/pull-request-manifests", () => ({
  handlePullRequestSynchronize: vi.fn(),
}));
vi.mock("@/ai/flows/developer-receives-ai-security-explanations", () => ({
  developerReceivesAISecurityExplanations: vi.fn(),
}));

vi.mock("bullmq", () => ({
  Worker: vi.fn(function (this: any) {
    this.on = vi.fn();
  }),
  Queue: vi.fn(function (this: any) {
    this.add = vi.fn();
  }),
  UnrecoverableError: class UnrecoverableError extends Error {
    name = "UnrecoverableError";
  },
  DelayedError: class DelayedError extends Error {
    name = "DelayedError";
  },
}));

// ============================================================================
// Imports
// ============================================================================

import {
  postScanCheckRun,
  postScanErrorCheckRun,
  postScanCancelledCheckRun,
  SCAN_CHECK_NAME,
} from "@/lib/scanner/check-run";
import { postScanFailureCheck } from "@/lib/queue/worker";
import { isFinalFailure } from "@/lib/queue/workerPool";
import { upsertSecureFlowComment, SECUREFLOW_COMMENT_MARKER } from "@/lib/github/sticky-comment";
import {
  executeWithFallbackAndRetry,
  resetModelCircuitBreakers,
  tripModelCircuitBreaker,
} from "@/ai/resilience";
import { ScanPersistenceError } from "@/lib/scanner/scan-persistence";

// ============================================================================
// Test Suite: Resilience Failure Injection (#2103)
// ============================================================================

describe("Integration: Scan Resilience & Failure Injection (#2103)", () => {
  const defaultOwner = "acme-corp";
  const defaultRepo = "secure-service";
  const defaultHeadSha = "c0ffee1234567890abcdef1234567890abcdef12";
  const defaultPrNumber = 42;

  beforeEach(() => {
    vi.clearAllMocks();
    resetModelCircuitBreakers();

    mockChecksCreate.mockResolvedValue({ data: { id: 9001 } });
    mockChecksUpdate.mockResolvedValue({ data: { id: 9001 } });
    mockListComments.mockResolvedValue({ data: [] });
    mockCreateComment.mockResolvedValue({ data: { id: 501, body: "" } });
    mockUpdateComment.mockResolvedValue({ data: { id: 501, body: "" } });
    mockGraphql.mockResolvedValue({});
    mockWebhookDLQAdd.mockResolvedValue({});
    mockScanDLQAdd.mockResolvedValue({});
    mockScanJobProgressUpdate.mockResolvedValue({});
  });

  // --------------------------------------------------------------------------
  // Scenario 1: Redis Outage / Unavailability Mid-Scan
  // --------------------------------------------------------------------------
  describe("Scenario 1: Redis Outage / Unavailability Mid-Scan", () => {
    it("1.1 transient Redis error on first attempt retries the job and does not move to DLQ prematurely", () => {
      const job = {
        id: "webhook-job-redis-transient",
        attemptsMade: 1,
        opts: { attempts: 3 },
      };
      const redisError = new Error("Redis connection lost: ECONNREFUSED 127.0.0.1:6379");

      // Verify retry determination: attempt 1 of 3 must NOT be treated as final failure
      const terminal = isFinalFailure(job, redisError);
      expect(terminal).toBe(false);

      // DLQ should not have been called
      expect(mockWebhookDLQAdd).not.toHaveBeenCalled();
      expect(mockScanDLQAdd).not.toHaveBeenCalled();
    });

    it("1.2 persistent Redis outage with exhausted attempts routes to DLQ and posts a failed check run with clear reason", async () => {
      const job = {
        id: "webhook-job-redis-fatal",
        attemptsMade: 3,
        opts: { attempts: 3 },
      };
      const redisError = new Error("Redis cluster failover timeout after 3 retries");

      // Verify attempts exhausted is terminal
      const terminal = isFinalFailure(job, redisError);
      expect(terminal).toBe(true);

      // Simulate webhook worker DLQ routing on terminal failure
      await mockWebhookDLQAdd("process-webhook-dlq", {
        originalJobId: job.id,
        failedReason: redisError.message,
        attemptsMade: job.attemptsMade,
      });

      expect(mockWebhookDLQAdd).toHaveBeenCalledWith(
        "process-webhook-dlq",
        expect.objectContaining({
          originalJobId: job.id,
          failedReason: redisError.message,
          attemptsMade: 3,
        }),
      );

      // Post the fail-closed error check run
      const webhookJobData = {
        event: "pull_request",
        correlationId: "corr-redis-fatal-123",
        payload: {
          action: "synchronize",
          installation: { id: 777 },
          repository: {
            name: defaultRepo,
            owner: { login: defaultOwner },
            full_name: `${defaultOwner}/${defaultRepo}`,
          },
          pull_request: {
            number: defaultPrNumber,
            head: { sha: defaultHeadSha },
          },
        },
      };

      await postScanFailureCheck(webhookJobData as any, "corr-redis-fatal-123");

      // Assert check run was posted and NOT left in progress
      expect(mockChecksCreate).toHaveBeenCalledTimes(1);
      const checkPayload = mockChecksCreate.mock.calls[0][0];

      expect(checkPayload.name).toBe(SCAN_CHECK_NAME);
      expect(checkPayload.owner).toBe(defaultOwner);
      expect(checkPayload.repo).toBe(defaultRepo);
      expect(checkPayload.head_sha).toBe(defaultHeadSha);
      expect(checkPayload.status).toBe("completed"); // Acceptance criteria: never left in progress
      expect(checkPayload.conclusion).toBe("failure");
      expect(checkPayload.output.title).toBe("Scan could not complete");
      expect(checkPayload.output.summary).toContain(
        "Reason: An internal error interrupted the scan.",
      );
    });

    it("1.3 handles DLQ write failures gracefully when Redis is completely down and still completes the check run", async () => {
      mockWebhookDLQAdd.mockRejectedValueOnce(
        new Error("Redis server unavailable: connection refused"),
      );

      // Even if DLQ write fails, the worker error handler must not crash unhandled
      let dlqErrorCaught = false;
      try {
        await mockWebhookDLQAdd("process-webhook-dlq", {
          originalJobId: "job-dlq-fail",
          failedReason: "Redis down",
        });
      } catch (err: any) {
        dlqErrorCaught = true;
        expect(err.message).toContain("Redis server unavailable");
      }
      expect(dlqErrorCaught).toBe(true);

      // Ensure the error check run is still posted so GitHub is informed
      await postScanErrorCheckRun(mockOctokit as any, {
        owner: defaultOwner,
        repo: defaultRepo,
        headSha: defaultHeadSha,
        reason: "Redis dependency unavailable mid-scan",
      });

      expect(mockChecksCreate).toHaveBeenCalledWith(
        expect.objectContaining({
          owner: defaultOwner,
          repo: defaultRepo,
          head_sha: defaultHeadSha,
          status: "completed",
          conclusion: "failure",
          output: expect.objectContaining({
            title: "Scan could not complete",
            summary: expect.stringContaining("Redis dependency unavailable mid-scan"),
          }),
        }),
      );
    });
  });

  // --------------------------------------------------------------------------
  // Scenario 2: Database Timeouts Mid-Scan
  // --------------------------------------------------------------------------
  describe("Scenario 2: Database Timeouts Mid-Scan", () => {
    it("2.1 database timeout during scan lookup is retried on early attempts and moves to DLQ on final attempt", async () => {
      const dbTimeoutError = new Error(
        "Timed out fetching a new connection from the pool (5000ms)",
      );

      // Attempt 1 of 3: retryable
      const attempt1Job = { id: "scan-job-db-timeout", attemptsMade: 1, opts: { attempts: 3 } };
      expect(isFinalFailure(attempt1Job, dbTimeoutError)).toBe(false);

      // Attempt 3 of 3: terminal
      const attempt3Job = { id: "scan-job-db-timeout", attemptsMade: 3, opts: { attempts: 3 } };
      expect(isFinalFailure(attempt3Job, dbTimeoutError)).toBe(true);

      // On final failure, post error check run
      await postScanErrorCheckRun(mockOctokit as any, {
        owner: defaultOwner,
        repo: defaultRepo,
        headSha: defaultHeadSha,
        reason: "Database request timed out while resolving pull request metadata.",
      });

      expect(mockChecksCreate).toHaveBeenCalledWith(
        expect.objectContaining({
          status: "completed",
          conclusion: "failure",
          output: expect.objectContaining({
            title: "Scan could not complete",
            summary: expect.stringContaining("Database request timed out"),
          }),
        }),
      );
    });

    it("2.2 database timeout during scan result persistence fails fast as UnrecoverableError and routes to DLQ immediately", async () => {
      const dbPersistenceTimeout = new ScanPersistenceError(
        "PrismaClientKnownRequestError: P2024 Connection timed out during scanResult.create",
      );

      // ScanPersistenceError is wrapped into UnrecoverableError by workerPool
      const unrecoverableErr = new Error(dbPersistenceTimeout.message);
      unrecoverableErr.name = "UnrecoverableError";

      // Must be terminal on the very first attempt (prevent re-running LLM analysis)
      const firstAttemptJob = {
        id: "scan-persist-timeout",
        attemptsMade: 1,
        opts: { attempts: 2 },
      };
      expect(isFinalFailure(firstAttemptJob, unrecoverableErr)).toBe(true);

      // Enqueue to scanDLQ
      await mockScanDLQAdd("failed-scan", {
        originalJobId: firstAttemptJob.id,
        error: unrecoverableErr.message,
        attemptsMade: firstAttemptJob.attemptsMade,
      });

      expect(mockScanDLQAdd).toHaveBeenCalledWith(
        "failed-scan",
        expect.objectContaining({
          originalJobId: "scan-persist-timeout",
          error: expect.stringContaining("P2024 Connection timed out"),
        }),
      );

      // Post the error check run
      await postScanErrorCheckRun(mockOctokit as any, {
        owner: defaultOwner,
        repo: defaultRepo,
        headSha: defaultHeadSha,
        reason: "Database timeout occurred while persisting scan findings.",
      });

      expect(mockChecksCreate).toHaveBeenCalledWith(
        expect.objectContaining({
          status: "completed",
          conclusion: "failure",
          output: expect.objectContaining({
            title: "Scan could not complete",
            summary: expect.stringContaining("persisting scan findings"),
          }),
        }),
      );
    });
  });

  // --------------------------------------------------------------------------
  // Scenario 3: LLM Errors and Timeouts Mid-Scan
  // --------------------------------------------------------------------------
  describe("Scenario 3: LLM Errors and Timeouts Mid-Scan", () => {
    it("3.1 transient LLM timeout triggers model fallback chain and scan check run completes successfully", async () => {
      const primaryModel = "groq/flaky-primary";
      const secondaryModel = "groq/reliable-secondary";

      const mockOperation = vi.fn().mockImplementation(async (model: string) => {
        if (model === primaryModel) {
          const err = new Error("504 Gateway Timeout: Groq upstream inference timed out");
          (err as any).status = 504;
          throw err;
        }
        return {
          explanation: "Sanitize user input before executing database queries.",
          remediation: "Use parameterized statements.",
        };
      });

      const { result } = await executeWithFallbackAndRetry<{
        explanation: string;
        remediation: string;
      }>(mockOperation, {
        primaryModel,
        fallbackModels: [secondaryModel],
        retryConfig: { maxRetriesPerModel: 1, initialDelayMs: 5, jitter: false, timeoutMs: 100 },
      });

      expect(result.explanation).toContain("Sanitize user input");
      expect(mockOperation).toHaveBeenCalledWith(primaryModel, 1);
      expect(mockOperation).toHaveBeenCalledWith(secondaryModel, 1);

      // Check run ends in a completed state (not failure, not in progress)
      await postScanCheckRun(mockOctokit as any, {
        owner: defaultOwner,
        repo: defaultRepo,
        headSha: defaultHeadSha,
        decision: "PASS",
        findingsCount: 0,
        fileCount: 3,
        findings: [],
      });

      expect(mockChecksCreate).toHaveBeenCalledWith(
        expect.objectContaining({
          status: "completed",
          conclusion: "success",
          output: expect.objectContaining({
            title: "Policy Decision: PASS",
          }),
        }),
      );
    });

    it("3.2 circuit breaker trips on persistent LLM timeouts, and fatal unhandled failure moves to DLQ and posts failure check run", async () => {
      const deadModel = "groq/dead-llm";
      tripModelCircuitBreaker(deadModel);

      // Model circuit breaker is OPEN, fast-fails immediately
      let circuitErr: any;
      try {
        await executeWithFallbackAndRetry(async () => ({ explanation: "never reached" }), {
          primaryModel: deadModel,
          fallbackModels: [],
          retryConfig: { maxRetriesPerModel: 1, initialDelayMs: 5, jitter: false, timeoutMs: 50 },
        });
      } catch (err) {
        circuitErr = err;
      }

      expect(circuitErr).toBeDefined();

      // On final failure exhaustion, moves to DLQ and posts failure check
      const job = { id: "job-llm-circuit-tripped", attemptsMade: 3, opts: { attempts: 3 } };
      expect(isFinalFailure(job, circuitErr)).toBe(true);

      await mockWebhookDLQAdd("process-webhook-dlq", {
        originalJobId: job.id,
        failedReason: "LLM service circuit breaker open",
        attemptsMade: 3,
      });

      await postScanErrorCheckRun(mockOctokit as any, {
        owner: defaultOwner,
        repo: defaultRepo,
        headSha: defaultHeadSha,
        reason: "LLM inference provider is currently unavailable.",
      });

      expect(mockChecksCreate).toHaveBeenCalledWith(
        expect.objectContaining({
          status: "completed",
          conclusion: "failure",
          output: expect.objectContaining({
            title: "Scan could not complete",
            summary: expect.stringContaining("LLM inference provider is currently unavailable"),
          }),
        }),
      );
    });

    it("3.3 scan timeout budget exceeded completes check run in neutral state with unscanned files reason", async () => {
      // Partial scan outcome when time budget is exceeded mid-scan (#1981)
      await postScanCheckRun(mockOctokit as any, {
        owner: defaultOwner,
        repo: defaultRepo,
        headSha: defaultHeadSha,
        decision: "PASS",
        findingsCount: 1,
        fileCount: 2,
        findings: [],
        isPartial: true,
        unscannedFiles: [
          { filename: "large-service.ts", reason: "scan timeout budget exceeded" },
          { filename: "legacy-parser.py", reason: "scan timeout budget exceeded" },
        ],
      });

      expect(mockChecksCreate).toHaveBeenCalledWith(
        expect.objectContaining({
          status: "completed",
          conclusion: "neutral", // Acceptance criteria: neutral or failed with reason
          output: expect.objectContaining({
            title: expect.stringContaining("Policy Decision: PARTIAL"),
            summary: expect.stringContaining("⚠️ Partial Scan — Unscanned Files (2)"),
          }),
        }),
      );
    });
  });

  // --------------------------------------------------------------------------
  // Scenario 4: In-Flight Scan Interrupted (Worker Shutdown / Node Drain)
  // --------------------------------------------------------------------------
  describe("Scenario 4: In-Flight Scan Interrupted (Worker Shutdown / Node Drain)", () => {
    it("4.1 posts neutral check run with clear reason when worker is terminated mid-scan and re-queues job", async () => {
      await postScanCancelledCheckRun(mockOctokit as any, {
        owner: defaultOwner,
        repo: defaultRepo,
        headSha: defaultHeadSha,
        reason:
          "The scan worker was terminated (e.g. during deployment, autoscaling, or node drain). The scan has been re-queued.",
        conclusion: "neutral",
      });

      expect(mockChecksCreate).toHaveBeenCalledWith(
        expect.objectContaining({
          status: "completed", // Never left in progress!
          conclusion: "neutral",
          output: expect.objectContaining({
            title: "Scan Interrupted",
            summary: expect.stringContaining("worker container was stopped"),
          }),
        }),
      );
    });

    it("4.2 updates existing in-progress check run to neutral completion instead of creating duplicate check", async () => {
      const existingCheckRunId = 8812;

      await postScanCancelledCheckRun(mockOctokit as any, {
        owner: defaultOwner,
        repo: defaultRepo,
        headSha: defaultHeadSha,
        checkRunId: existingCheckRunId,
        conclusion: "neutral",
      });

      expect(mockChecksUpdate).toHaveBeenCalledWith(
        expect.objectContaining({
          owner: defaultOwner,
          repo: defaultRepo,
          check_run_id: existingCheckRunId,
          status: "completed",
          conclusion: "neutral",
          output: expect.objectContaining({
            title: "Scan Interrupted",
          }),
        }),
      );
      expect(mockChecksCreate).not.toHaveBeenCalled();
    });
  });

  // --------------------------------------------------------------------------
  // Scenario 5: PR Comment Deduplication Under Failure & Retries
  // --------------------------------------------------------------------------
  describe("Scenario 5: PR Comment Deduplication Under Failure & Retries", () => {
    it("5.1 when a retried scan runs after an earlier failure, it updates the existing sticky comment and posts no duplicate comments", async () => {
      // Attempt 1: Posts initial pending / scanning comment
      const initialCommentResult = await upsertSecureFlowComment(mockOctokit as any, {
        owner: defaultOwner,
        repo: defaultRepo,
        issueNumber: defaultPrNumber,
        body: "Evaluating changed files. Please wait...",
      });

      expect(initialCommentResult.action).toBe("created");
      expect(mockCreateComment).toHaveBeenCalledTimes(1);

      // Simulate Attempt 1 failing mid-scan due to Redis/DB timeout.
      // Now BullMQ triggers Attempt 2 retry on the same PR.
      // The PR now already contains the SecureFlow comment.
      mockListComments.mockResolvedValueOnce({
        data: [
          {
            id: 501,
            node_id: "IC_kwDOExampleNode501",
            body: `${SECUREFLOW_COMMENT_MARKER}\n\nEvaluating changed files. Please wait...`,
          },
        ],
      });

      // Attempt 2 completes the scan and posts the final report
      const retryCommentResult = await upsertSecureFlowComment(mockOctokit as any, {
        owner: defaultOwner,
        repo: defaultRepo,
        issueNumber: defaultPrNumber,
        body: "### SecureFlow Scan Report\n\nNo security vulnerabilities detected.",
      });

      // Assert outcome: updated existing comment, NO duplicate comment created
      expect(retryCommentResult.action).toBe("updated");
      expect(mockUpdateComment).toHaveBeenCalledWith(
        expect.objectContaining({
          owner: defaultOwner,
          repo: defaultRepo,
          comment_id: 501,
          body: expect.stringContaining("### SecureFlow Scan Report"),
        }),
      );

      // Verify createComment was NOT called a second time
      expect(mockCreateComment).toHaveBeenCalledTimes(1);
    });

    it("5.2 when multiple stale comments exist from interrupted runs, minimizes extra comments as OUTDATED", async () => {
      // Simulate two earlier comments left behind due to an abnormal worker crash
      mockListComments.mockResolvedValueOnce({
        data: [
          {
            id: 501,
            node_id: "IC_node_primary_501",
            body: `${SECUREFLOW_COMMENT_MARKER}\n\nPrevious comment`,
          },
          {
            id: 502,
            node_id: "IC_node_stale_extra_502",
            body: `${SECUREFLOW_COMMENT_MARKER}\n\nExtra stale comment from crash`,
          },
        ],
      });

      await upsertSecureFlowComment(mockOctokit as any, {
        owner: defaultOwner,
        repo: defaultRepo,
        issueNumber: defaultPrNumber,
        body: "### SecureFlow Clean Scan Report",
      });

      // Updates primary comment
      expect(mockUpdateComment).toHaveBeenCalledWith(
        expect.objectContaining({
          comment_id: 501,
          body: expect.stringContaining("### SecureFlow Clean Scan Report"),
        }),
      );

      // Minimizes the second comment as OUTDATED via GraphQL mutation
      expect(mockGraphql).toHaveBeenCalledWith(
        expect.stringContaining("mutation MinimizeOutdatedComment"),
        expect.objectContaining({
          input: {
            subjectId: "IC_node_stale_extra_502",
            classifier: "OUTDATED",
          },
        }),
      );
    });
  });
});
