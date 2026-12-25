/**
 * Worker Pool — Manages concurrent scan processing with concurrency limits.
 *
 * Controls how many vulnerability scans run simultaneously to prevent
 * resource exhaustion. Each scan processes file chunks in parallel within
 * its allocated concurrency slot.
 *
 * Usage:
 *   import { scanWorkerPool } from '@/lib/queue/workerPool';
 *   scanWorkerPool.start();   // Start processing jobs
 *   scanWorkerPool.stop();    // Graceful shutdown
 */

import { Worker, Job, DelayedError, UnrecoverableError } from "bullmq";
import { redis } from "./redis";
import { acquireLock, releaseLock, startLockHeartbeat, ScanLeaseLostError } from "./lock";
import {
  acquireInstallationScanSlot,
  INSTALLATION_SLOT_RETRY_MS,
} from "./installation-scan-capacity";
import { scanDLQ, type ScanJobData, updateScanJobProgress } from "./scanQueue";
import { processScanJob } from "@/lib/scanner/scanEngine";
import { logger } from "@/lib/logger";
import {
  extractTraceContext,
  extractTraceIdFromContext,
  runWithTraceContext,
  withSpan,
} from "@/lib/tracing";
import {
  InvalidInstallationIdError,
  ScanPersistenceError,
  scanJobCompletion,
} from "@/lib/scanner/scan-persistence";
import { DEFAULT_SCAN_WORKER_CONCURRENCY } from "./scan-worker-bootstrap";
import {
  registerInFlightScan,
  unregisterInFlightScan,
  type ActiveScan,
  recoverActiveScanJob,
  ScanInterruptedError,
} from "./in-flight-scans";
import { postScanCancelledCheckRun } from "../scanner/check-run";
import { getGitHubAppCredentials } from "@/lib/github/app-auth";
import { App } from "octokit";

/** Maximum time a single scan job can run before being timed out. */
const SCAN_JOB_TIMEOUT_MS = 600_000; // 10 minutes

/**
 * How often the queue is checked for jobs whose lock has lapsed.
 *
 * Was passed under `settings`, where BullMQ v5 does not read it — `stalledInterval`
 * is a top-level `WorkerOptions` field and `AdvancedOptions` has no such
 * property, which is what `tsc` was reporting. The value was therefore ignored
 * and the default 30 s applied, against a `lockDuration` of ten minutes.
 */
const STALLED_CHECK_INTERVAL_MS = 60_000;
const PR_LOCK_MS = 60_000;

/**
 * Whether BullMQ is done with a failed job: its attempts are used up, or it
 * threw `UnrecoverableError`, which ends the retry chain on any attempt.
 */
export function isFinalFailure(
  job: { attemptsMade: number; opts: { attempts?: number } },
  err: { name?: string },
): boolean {
  return err.name === "UnrecoverableError" || job.attemptsMade >= (job.opts.attempts ?? 2);
}

export interface WorkerPoolOptions {
  concurrency?: number;
  jobTimeoutMs?: number;
}

/**
 * Scan Worker Pool
 *
 * Wraps a BullMQ Worker with concurrency control and lifecycle management.
 * Handles job completion, failure, and DLQ routing.
 */
class ScanWorkerPool {
  private worker: Worker<ScanJobData> | null = null;
  private running = false;
  private concurrency: number;

  constructor(concurrency: number = DEFAULT_SCAN_WORKER_CONCURRENCY) {
    this.concurrency = concurrency;
  }

  /**
   * Start the worker pool.
   *
   * Begins processing scan jobs from the queue with the configured concurrency.
   *
   * `concurrency` is the value `resolveScanWorkerConcurrency` validated at
   * startup (`planWorkerStartup().scanConcurrency`). Passing it here is what
   * makes that validation apply: the singleton used to read the variable again
   * with a bare `parseInt`, which disagreed with the validator on an empty
   * value — the validator falls back to the default, `parseInt("")` is NaN,
   * and BullMQ throws on a NaN concurrency.
   */
  start(concurrency?: number): void {
    if (this.running) {
      logger.warn("[WorkerPool] Already running");
      return;
    }

    if (concurrency !== undefined) this.concurrency = concurrency;

    this.worker = new Worker<ScanJobData>(
      "vulnerability-scans",
      async (job: Job<ScanJobData>, token?: string) => {
        const lockKey = `pr-scan:${job.data.repositoryFullName}:${job.data.prNumber}`;
        const lockToken = await acquireLock(lockKey, PR_LOCK_MS);
        if (!lockToken) {
          await job.moveToDelayed(Date.now() + INSTALLATION_SLOT_RETRY_MS, token);
          throw new DelayedError();
        }
        const heartbeat = startLockHeartbeat(lockKey, lockToken, PR_LOCK_MS);
        try {
          const release = await acquireInstallationScanSlot(job.data.installationId);
          if (!release) {
            await job.moveToDelayed(Date.now() + INSTALLATION_SLOT_RETRY_MS, token);
            throw new DelayedError();
          }
          try {
            return await this.processJob(job, () => {
              if (heartbeat.lost) throw new ScanLeaseLostError();
            });
          } finally {
            await release();
          }
        } finally {
          heartbeat.stop();
          await releaseLock(lockKey, lockToken);
        }
      },
      {
        connection: redis as any,
        concurrency: this.concurrency,
        lockDuration: SCAN_JOB_TIMEOUT_MS,
        lockRenewTime: 30_000, // Renew lock every 30s
        stalledInterval: STALLED_CHECK_INTERVAL_MS,
        maxStalledCount: 1,
      },
    );

    this.worker.on("completed", (job) => {
      const correlationId = job.data?.correlationId || job.data?.scanJobId || job.id;
      logger
        .child({ correlationId, scanJobId: job.data?.scanJobId, jobId: job.id })
        .info(
          `[WorkerPool] Job ${job.id} completed for ${job.data.repositoryFullName}#${job.data.prNumber}`,
        );
    });

    this.worker.on("failed", async (job, err) => {
      const correlationId = job?.data?.correlationId || job?.data?.scanJobId || job?.id;
      const log = logger.child({ correlationId, scanJobId: job?.data?.scanJobId, jobId: job?.id });
      log.error(`[WorkerPool] Job ${job?.id} failed: ${err.message}`, { error: err.message });

      // Route to DLQ on permanent failure. `processJob` throws UnrecoverableError
      // for a persistence failure or a bad installation id, and BullMQ then fails
      // the job after that one attempt — `attemptsMade` is 1, below
      // `attempts`, so the count alone never routed those jobs to the DLQ.
      // Same rule as `outboundWorker` and `sbomWorker`.
      if (job && isFinalFailure(job, err)) {
        log.warn(`[WorkerPool] Routing job ${job.id} to DLQ after ${job.attemptsMade} attempts`);
        try {
          await scanDLQ.add("failed-scan", {
            ...job.data,
            correlationId,
            error: err.message,
          } as any);
        } catch (dlqErr) {
          // An `async` listener's rejection is an unhandled rejection, which
          // under Node's default policy takes the worker process down — so a
          // Redis blip while recording a failed job would stop every other scan
          // in flight. Logged and dropped instead.
          log.error(`[WorkerPool] Failed to route job ${job.id} to DLQ:`, {
            error: String(dlqErr),
          });
        }
      }
    });

    this.worker.on("error", (err) => {
      logger.error("[WorkerPool] Worker error", { error: err });
    });

    this.running = true;
    logger.info(`[WorkerPool] Started with concurrency=${this.concurrency}`);
  }

  /**
   * Gracefully stop the worker pool.
   *
   * Waits for active jobs to complete before shutting down.
   */
  async stop(): Promise<void> {
    if (!this.worker || !this.running) {
      return;
    }

    logger.info("[WorkerPool] Stopping...");
    await this.worker.close();
    this.worker = null;
    this.running = false;
    logger.info("[WorkerPool] Stopped");
  }

  /**
   * Check if the worker pool is running.
   */
  isRunning(): boolean {
    return this.running;
  }

  /**
   * Get current concurrency setting.
   */
  getConcurrency(): number {
    return this.concurrency;
  }

  /**
   * Process a single scan job.
   */
  private async processJob(
    job: Job<ScanJobData>,
    assertExecution: () => void,
  ): Promise<{ scanJobId: string }> {
    const { scanJobId } = job.data;
    const correlationId = job.data.correlationId || scanJobId;
    const parentContext = extractTraceContext(job.data.traceContext);
    const traceId = extractTraceIdFromContext(parentContext);
    const log = logger.child({
      correlationId,
      ...(traceId ? { traceId } : {}),
      scanJobId,
      jobId: job.id,
    });

    return runWithTraceContext(parentContext, async () => {
      if (job.timestamp) {
        await withSpan(
          "queue.wait",
          async (span) => {
            span.setAttribute("secureflow.correlation_id", correlationId);
            span.setAttribute("secureflow.queue", "vulnerability-scans");
            if (job.id) span.setAttribute("secureflow.job_id", String(job.id));
            span.setAttribute("secureflow.wait_ms", Math.max(0, Date.now() - job.timestamp));
          },
          { parentContext, startTime: job.timestamp },
        );
      }

      log.info(
        `[WorkerPool] Processing scan job ${job.id} (${job.data.repositoryFullName}#${job.data.prNumber})`,
      );

      // Mark as processing
      await updateScanJobProgress(scanJobId, {
        status: "PROCESSING",
        startedAt: new Date(),
        completedAt: null,
        error: null,
      });

      // Report initial progress
      await job.updateProgress({ phase: "starting", scannedFiles: 0 });

      const poolScanId = `scan-pool:${job.id || scanJobId}`;
      const repoParts = (job.data.repositoryFullName || "").split("/");
      const owner = repoParts[0] || "";
      const repo = repoParts[1] || "";

      const inFlightScan: ActiveScan = {
        id: poolScanId,
        job,
        repositoryFullName: job.data.repositoryFullName,
        owner,
        repo,
        prNumber: job.data.prNumber,
        headSha: job.data.headSha,
        installationId: job.data.installationId,
        cancelCheckRun: async (reason) => {
          try {
            if (!job.data.installationId || !owner || !repo || !job.data.headSha) return;
            const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
            const appClient = new App({
              appId,
              privateKey,
              ...(customOctokit ? { Octokit: customOctokit } : {}),
            });
            const octokit = await appClient.getInstallationOctokit(Number(job.data.installationId));
            await postScanCancelledCheckRun(octokit as any, {
              owner,
              repo,
              headSha: job.data.headSha,
              reason,
              conclusion: "neutral",
            });
          } catch (cancelErr: any) {
            log.error("[WorkerPool] Failed to post cancelled check run during shutdown:", {
              error: cancelErr?.message || String(cancelErr),
            });
          }
        },
        requeueJob: () => recoverActiveScanJob(job),
      };
      const assertRunning = () => {
        if (inFlightScan.interrupted) throw new ScanInterruptedError();
        assertExecution();
      };
      registerInFlightScan(inFlightScan);

      try {
        const result = await processScanJob(
          job.data,
          (progress) => {
            // Update job progress for BullMQ monitoring
            job.updateProgress(progress).catch(() => {});
          },
          { assertExecution: assertRunning },
        );

        // Mark as completed. The decision goes through `scanJobCompletion`, which
        // maps the scanner's verdict onto a `PolicyDecision` member — writing
        // `'REVIEW REQUIRED'` here is what made this update throw, and the catch
        // below then marked a perfectly good scan FAILED and re-ran it (#747).
        assertRunning();
        await updateScanJobProgress(scanJobId, { ...scanJobCompletion(result), error: null });

        return { scanJobId };
      } catch (err) {
        if (inFlightScan.interrupted) throw new DelayedError();
        const errorMessage = err instanceof Error ? err.message : "Unknown error";

        const failure =
          err instanceof ScanPersistenceError || err instanceof InvalidInstallationIdError
            ? new UnrecoverableError(errorMessage)
            : err;
        // BullMQ increments attemptsMade after the processor rejects. Use the
        // impending count here and the recorded count in the failed event.
        const terminal = isFinalFailure(
          { attemptsMade: job.attemptsMade + 1, opts: job.opts },
          failure instanceof Error ? failure : {},
        );
        await updateScanJobProgress(scanJobId, {
          status: terminal ? "FAILED" : "PENDING",
          error: errorMessage,
          completedAt: terminal ? new Date() : null,
        }).catch(() => {});

        // Two failures are worth failing on the first pass rather than after the
        // full retry chain, following the same reasoning as `outboundWorker`:
        //
        //  - a malformed installation id will be exactly as malformed next time;
        //  - a persistence failure happens *after* the check run and the PR
        //    comment have already been posted, so retrying duplicates both while
        //    repeating the LLM spend, and cannot fix a rejected write.
        throw failure;
      } finally {
        unregisterInFlightScan(poolScanId);
      }
    });
  }
}

// --- Singleton ---

export const scanWorkerPool = new ScanWorkerPool();

/**
 * Convenience: start the scan worker pool.
 */
export function startScanWorker(concurrency?: number): void {
  scanWorkerPool.start(concurrency);
}

/**
 * Convenience: stop the scan worker pool gracefully.
 */
export async function stopScanWorker(): Promise<void> {
  await scanWorkerPool.stop();
}
