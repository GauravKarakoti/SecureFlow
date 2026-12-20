import { Worker, type Job } from "bullmq";
import { redis } from "./redis";
import { isInlineWebhookWorkerEnabled } from "./inline-worker-flag";
import { webhookQueue, webhookDLQ, type WebhookJobData } from "./webhookQueue";
import { dlqRetryStateFor } from "./dlq-auto-retry";
import { isGitHubApiRateLimitError, extractGitHubRetryAfterMs } from "@/lib/github/throttling";
import { logger } from "@/lib/logger";
import { executeWebhookJob, postScanFailureCheck } from "./webhook-processor";

export * from "./webhook-processor";

export const worker: Worker<WebhookJobData> = isInlineWebhookWorkerEnabled()
  ? ({ on: () => {}, close: async () => {} } as unknown as Worker<WebhookJobData>)
  : new Worker<WebhookJobData>("github-webhooks", executeWebhookJob, {
      connection: redis as any,
    });

worker.on("completed", (job: Job) => {
  const correlationId =
    (job.data as WebhookJobData)?.correlationId ||
    (job.data as WebhookJobData)?.deliveryId ||
    job.id;
  logger.child({ correlationId, jobId: job.id }).info(`[QUEUE] Job ${job.id} completed.`);
});
worker.on("error", (err: Error) => {
  console.error("[QUEUE] Worker connection error:", err);
  logger.error("[QUEUE] Worker connection error:", { error: err.message });
});
worker.on("failed", async (job: Job | undefined, err: Error) => {
  if (!job) return;
  const correlationId =
    (job.data as WebhookJobData)?.correlationId ||
    (job.data as WebhookJobData)?.deliveryId ||
    job.id;
  const log = logger.child({ correlationId, jobId: job.id });

  // Rate limit protection (#2014):
  // If the failure was caused by GitHub primary or secondary rate limits,
  // delay and requeue the job instead of moving it to the dead letter queue.
  if (isGitHubApiRateLimitError(err)) {
    const delayMs = extractGitHubRetryAfterMs(err);
    log.warn(
      `[RATE_LIMIT_BACKOFF] Job ${job.id} rate-limited by GitHub API. Delaying retry by ${Math.ceil(
        delayMs / 1000,
      )}s without moving to DLQ: ${err.message}`,
      { delayMs, attemptsMade: job.attemptsMade },
    );

    try {
      if (job.data) {
        await webhookQueue.add("process-webhook", job.data, {
          jobId: job.id ? `${job.id}-ratelimit-${Date.now()}` : undefined,
          delay: delayMs,
          priority: 2,
        });
      }
      return;
    } catch (requeueErr: any) {
      log.error(`Failed to delay rate-limited job ${job.id}:`, { error: requeueErr?.message });
    }
  }

  const maxAttempts = job.opts.attempts || 3;
  if (job.attemptsMade >= maxAttempts) {
    log.error(
      `[DLQ] Job ${job.id} failed permanently after ${job.attemptsMade} attempts: ${err.message}`,
      { error: err.message, attemptsMade: job.attemptsMade },
    );
    try {
      await webhookDLQ.add(
        "process-webhook-dlq",
        {
          originalJobId: job.id,
          data: job.data,
          correlationId,
          failedReason: err.message,
          failedAt: new Date().toISOString(),
          attemptsMade: job.attemptsMade,
          ...dlqRetryStateFor(job.data?.dlqAutoRetryCount),
        },
        {
          attempts: 1,
        },
      );
    } catch (dlqErr: any) {
      log.error(`Failed to route job ${job.id} to DLQ:`, { error: dlqErr?.message });
    }

    // After DLQ routing, so a slow GitHub call can never delay the DLQ entry.
    // A stale execution must not overwrite its successor with an error check.
    if (
      err.name !== "ScanLeaseLostError" &&
      err.name !== "ScanInterruptedError" &&
      !(err as any).__checkRunConcluded &&
      err.name !== "SupersededScanError"
    ) {
      await postScanFailureCheck(job.data, correlationId, err);
    }
  } else {
    log.warn(
      `[QUEUE] Job ${job.id} failed (attempt ${job.attemptsMade}/${maxAttempts}), retrying with exponential backoff: ${err.message}`,
      { attemptsMade: job.attemptsMade, maxAttempts, error: err.message },
    );
  }
});
