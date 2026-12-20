import crypto from "node:crypto";
import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { AppError } from "@/lib/middleware/error-handler";
import { addWebhookJob, type WebhookJobData } from "@/lib/queue/webhookQueue";
import { SCM_PULL_REQUEST_EVENT, enqueueWebhookScanJob } from "@/lib/queue/webhook-scan-job";
import { webhookJobId } from "@/lib/github/webhook-verification";
import { claimPersistentWebhookDelivery, releaseWebhookDelivery } from "@/lib/github/webhook-dedup";
import {
  recordWebhookDelivery,
  WEBHOOK_REASON_CODES,
  type WebhookOutcome,
  type WebhookReasonCode,
} from "@/lib/webhooks/delivery-recorder";
import type { NormalizedScmPrEvent, ScmProvider } from "./scm-pr-normalizer";

export { SCM_PULL_REQUEST_EVENT };

export interface ScmLoggerLike {
  info: (message: string, meta?: Record<string, unknown>) => void;
  warn: (message: string, meta?: Record<string, unknown>) => void;
  error: (message: string, meta?: Record<string, unknown>) => void;
}

export interface RecordScmDeliveryInput {
  deliveryId: string;
  eventType: string;
  action?: string | null;
  repository?: string | null;
  outcome: WebhookOutcome;
  reasonCode: WebhookReasonCode;
  error?: string | null;
}

/**
 * Derives a provider-namespaced delivery ID for Bitbucket/GitLab webhooks so
 * delivery deduplication and BullMQ job IDs never collide across SCM providers.
 */
export function resolveScmDeliveryId(
  provider: ScmProvider,
  eventName: string,
  explicitUuid: string | null | undefined,
  rawBody: string | Uint8Array,
): string {
  const trimmedUuid = explicitUuid?.trim().toLowerCase();
  if (trimmedUuid) {
    return `${provider}:${trimmedUuid}`;
  }

  const hash = crypto.createHash("sha256");
  hash.update(`${provider}:${eventName}\0`);
  if (typeof rawBody === "string") {
    hash.update(rawBody, "utf8");
  } else {
    hash.update(rawBody);
  }
  return `${provider}:sha256:${hash.digest("hex").slice(0, 32)}`;
}

/**
 * Best-effort delivery diagnostics write so logging issues never disrupt webhook acks.
 */
export async function safeRecordScmDelivery(input: RecordScmDeliveryInput): Promise<void> {
  try {
    await recordWebhookDelivery({
      deliveryId: input.deliveryId,
      eventType: input.eventType,
      action: input.action ?? null,
      repository: input.repository ?? null,
      outcome: input.outcome,
      reasonCode: input.reasonCode,
      error: input.error ?? null,
    });
  } catch {
    // Delivery table diagnostics are non-critical for webhook ingestion.
  }
}

export interface DispatchScmPrWebhookInput {
  provider: ScmProvider;
  rawEvent: string;
  normalized: NormalizedScmPrEvent;
  rawPayload: Record<string, unknown>;
  rawBody: string | Uint8Array;
  explicitDeliveryUuid?: string | null;
  queuedMessage: string;
  logger: ScmLoggerLike;
}

/**
 * Deduplicates an incoming Bitbucket/GitLab PR/MR webhook, persists a durable
 * ScanJob row (coalescing concurrent deliveries for the same commit), enqueues
 * the normalized event into BullMQ with Database DLQ fallback, and records delivery state.
 */
export async function dispatchScmPrWebhook(
  input: DispatchScmPrWebhookInput,
): Promise<NextResponse> {
  const {
    provider,
    rawEvent,
    normalized,
    rawPayload,
    rawBody,
    explicitDeliveryUuid,
    queuedMessage,
    logger,
  } = input;

  const deliveryId = resolveScmDeliveryId(provider, rawEvent, explicitDeliveryUuid, rawBody);
  const correlationId = crypto.randomUUID();
  const db = prisma as any;

  // 1. Atomic delivery deduplication (Redis SET NX + Postgres WebhookEvent lock)
  const dedup = await claimPersistentWebhookDelivery(deliveryId, { db });
  if (dedup.isDuplicate) {
    logger.warn(`[WEBHOOK_DEDUPE] Duplicate ${provider} webhook delivery ignored`, {
      deliveryId,
      correlationId,
      event: rawEvent,
      repositorySlug: normalized.repositorySlug,
      prNumber: normalized.prNumber,
    });
    await safeRecordScmDelivery({
      deliveryId,
      eventType: rawEvent,
      action: normalized.action,
      repository: normalized.repositorySlug,
      outcome: "ignored",
      reasonCode: WEBHOOK_REASON_CODES.DUPLICATE,
      error: "Duplicate webhook delivery ignored",
    });
    return NextResponse.json(
      {
        status: "duplicate",
        message: "Duplicate webhook delivery ignored",
        deliveryId,
        correlationId,
      },
      { status: 200 },
    );
  }

  const scmJobPayload: Record<string, unknown> = {
    ...rawPayload,
    provider,
    rawEvent,
    normalized,
  };

  // 2. Persist durable PENDING ScanJob (and coalesce identical commits)
  let scanJobId: string | undefined;
  if (typeof db?.scanJob?.create === "function") {
    try {
      const enqueueResult = await enqueueWebhookScanJob({
        deliveryId,
        correlationId,
        event: SCM_PULL_REQUEST_EVENT,
        payload: scmJobPayload,
        db,
      });
      scanJobId = enqueueResult.scanJob.id;

      if (enqueueResult.commitDeduplicated) {
        logger.info(
          `Deduplicated concurrent ${provider} webhook delivery against ScanJob ${scanJobId}`,
          {
            deliveryId,
            correlationId,
            repositorySlug: normalized.repositorySlug,
            prNumber: normalized.prNumber,
            headSha: normalized.headSha,
          },
        );
        await safeRecordScmDelivery({
          deliveryId,
          eventType: rawEvent,
          action: normalized.action,
          repository: normalized.repositorySlug,
          outcome: "queued",
          reasonCode: WEBHOOK_REASON_CODES.QUEUED,
        });
        return NextResponse.json(
          {
            status: "queued",
            message: queuedMessage,
            deliveryId,
            correlationId,
            scanJobId,
            deduplicated: true,
            provider,
            repository: normalized.repositorySlug,
            prNumber: normalized.prNumber,
            headSha: normalized.headSha,
          },
          { status: 200 },
        );
      }
    } catch (scanJobErr: any) {
      logger.warn(
        `Failed to persist ScanJob for ${provider}; falling back to queue-only dispatch`,
        {
          error: scanJobErr?.message ?? String(scanJobErr),
          deliveryId,
          correlationId,
        },
      );
    }
  }

  // 3. Enqueue onto BullMQ with Database DLQ fallback when Redis/BullMQ is degraded
  const jobData: WebhookJobData = {
    payload: scmJobPayload,
    deliveryId,
    event: SCM_PULL_REQUEST_EVENT,
    correlationId,
    ...(scanJobId ? { scanJobId } : {}),
  };

  let dlqFallback = false;
  try {
    await addWebhookJob(jobData, { jobId: webhookJobId(deliveryId), replaceFailed: true });
    logger.info(`Enqueued ${provider} PR/MR webhook job`, {
      deliveryId,
      correlationId,
      scanJobId,
      repositorySlug: normalized.repositorySlug,
      prNumber: normalized.prNumber,
      headSha: normalized.headSha,
    });
  } catch (queueError: any) {
    logger.error(`[DLQ_FALLBACK] BullMQ enqueue failed for ${provider} delivery ${deliveryId}`, {
      error: queueError?.message ?? String(queueError),
      correlationId,
      scanJobId,
    });

    const canWriteDlq = typeof db?.webhookDlq?.create === "function";
    if (!canWriteDlq) {
      await releaseWebhookDelivery(deliveryId, { db });
      throw new AppError("Failed to enqueue webhook delivery for background processing", 503);
    }

    try {
      await db.webhookDlq.create({
        data: {
          deliveryId,
          event: SCM_PULL_REQUEST_EVENT,
          payload: scmJobPayload,
          errorMessage: queueError?.message || "BullMQ enqueue failure",
        },
      });
      dlqFallback = true;
      logger.info(`[DLQ_FALLBACK] Routed ${provider} delivery ${deliveryId} to Database DLQ`);
    } catch (dlqError: any) {
      logger.error(`[DLQ_FALLBACK] CRITICAL: Failed to persist ${provider} delivery to DLQ`, {
        deliveryId,
        error: dlqError?.message ?? String(dlqError),
      });
      await releaseWebhookDelivery(deliveryId, { db });
      throw new AppError("Failed to enqueue webhook delivery for background processing", 503);
    }
  }

  await safeRecordScmDelivery({
    deliveryId,
    eventType: rawEvent,
    action: normalized.action,
    repository: normalized.repositorySlug,
    outcome: "queued",
    reasonCode: WEBHOOK_REASON_CODES.QUEUED,
  });

  return NextResponse.json(
    {
      status: "queued",
      message: queuedMessage,
      deliveryId,
      correlationId,
      ...(scanJobId ? { scanJobId } : {}),
      ...(dlqFallback ? { dlqFallback: true } : {}),
      provider,
      repository: normalized.repositorySlug,
      prNumber: normalized.prNumber,
      headSha: normalized.headSha,
    },
    { status: 200 },
  );
}
