import { z } from "zod";
import prisma from "@/lib/prisma";
import { redis } from "@/lib/queue/redis";
import { SCM_PULL_REQUEST_EVENT } from "@/lib/queue/webhook-scan-job";
import {
  recordLatestPullRequestHead,
  type LatestHeadRedisClient,
} from "@/lib/scanner/pull-request-head";
import { recordWebhookDelivery, WEBHOOK_REASON_CODES } from "@/lib/webhooks/delivery-recorder";
import {
  normalizeBitbucketPrEvent,
  normalizeGitLabPrEvent,
  type NormalizedScmPrEvent,
} from "@/lib/webhooks/scm-pr-normalizer";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export { SCM_PULL_REQUEST_EVENT };

export const scmNormalizedPrSchema = z.object({
  provider: z.enum(["gitlab", "bitbucket"]),
  action: z.enum(["opened", "synchronize", "reopened", "closed"]),
  prNumber: z.number().int().positive(),
  title: z.string(),
  repositorySlug: z.string().min(1),
  headSha: z.string().min(1),
  sourceBranch: z.string(),
  baseBranch: z.string(),
  author: z.string(),
  url: z.string().optional(),
});

export interface ScmWorkerLog {
  info: (message: string, meta?: Record<string, unknown>) => void;
  warn: (message: string, meta?: Record<string, unknown>) => void;
  error: (message: string, meta?: Record<string, unknown>) => void;
}

export interface ExecuteScmWebhookJobInput {
  payload: Record<string, unknown>;
  deliveryId?: string;
  correlationId?: string;
  log: ScmWorkerLog;
  db?: any;
  redisClient?: LatestHeadRedisClient | null;
  scanPullRequest?: (
    files: FileChange[],
    activePolicies: never[],
    customIgnores: string[],
    customPlaceholders: string[],
    repositoryId: string,
  ) => Promise<ScanFinding[]>;
}

export interface ExecuteScmWebhookJobResult {
  normalized: NormalizedScmPrEvent;
  dbRepoId?: string;
  scannedFiles: number;
  vulnerabilitiesFound: number;
}

function resolveNormalizedScmPr(payload: Record<string, unknown>): NormalizedScmPrEvent {
  const candidate = payload.normalized;
  if (candidate && typeof candidate === "object") {
    const parsed = scmNormalizedPrSchema.safeParse(candidate);
    if (parsed.success) {
      return parsed.data;
    }
  }

  const provider = payload.provider;
  const rawEvent = typeof payload.rawEvent === "string" ? payload.rawEvent : "";
  const fallback =
    provider === "bitbucket" || rawEvent.startsWith("pullrequest:")
      ? normalizeBitbucketPrEvent(rawEvent || "pullrequest:created", payload)
      : provider === "gitlab" || rawEvent === "Merge Request Hook"
        ? normalizeGitLabPrEvent(payload)
        : null;

  if (!fallback) {
    throw new Error("Invalid normalized SCM PR payload: missing required PR metadata");
  }
  const validated = scmNormalizedPrSchema.safeParse(fallback);
  if (!validated.success) {
    throw new Error("Invalid normalized SCM PR payload");
  }
  return validated.data;
}

function extractValidFileChanges(payload: Record<string, unknown>): FileChange[] {
  if (!Array.isArray(payload.fileChanges)) return [];
  return payload.fileChanges
    .filter(
      (entry): entry is FileChange =>
        Boolean(entry) &&
        typeof entry === "object" &&
        typeof (entry as FileChange).filename === "string" &&
        typeof (entry as FileChange).patch === "string",
    )
    .map((entry) => ({ filename: entry.filename, patch: entry.patch }));
}

async function safeRecordWorkerDelivery(params: {
  deliveryId?: string;
  eventType: string;
  action: string;
  repository: string;
  outcome: "scanned" | "ignored";
  reasonCode: string;
  error?: string | null;
}) {
  if (!params.deliveryId) return;
  try {
    await recordWebhookDelivery({
      deliveryId: params.deliveryId,
      eventType: params.eventType,
      action: params.action,
      repository: params.repository,
      outcome: params.outcome,
      reasonCode: params.reasonCode,
      error: params.error ?? null,
    });
  } catch {
    // Non-fatal diagnostics failure
  }
}

/**
 * Executes a queued normalized Bitbucket/GitLab PR/MR webhook job in the worker
 * pipeline without requiring GitHub App installation credentials.
 */
export async function executeScmWebhookJob(
  input: ExecuteScmWebhookJobInput,
): Promise<ExecuteScmWebhookJobResult> {
  const { payload, deliveryId, correlationId, log } = input;
  const db = input.db ?? (prisma as any);
  const redisClient = input.redisClient !== undefined ? input.redisClient : (redis as any);

  const normalized = resolveNormalizedScmPr(payload);
  const rawEvent =
    typeof payload.rawEvent === "string" && payload.rawEvent.trim()
      ? payload.rawEvent
      : normalized.provider === "gitlab"
        ? "Merge Request Hook"
        : normalized.action === "synchronize"
          ? "pullrequest:updated"
          : "pullrequest:created";

  let dbRepo: { id: string; userId?: string | null } | null = null;
  if (typeof db?.repository?.findFirst === "function") {
    try {
      dbRepo = await db.repository.findFirst({
        where: { fullName: normalized.repositorySlug },
      });
    } catch {
      dbRepo = null;
    }
  }

  if (normalized.action === "closed") {
    log.info(
      `[Worker] Recorded closed ${normalized.provider} PR/MR #${normalized.prNumber} for ${normalized.repositorySlug}`,
      { correlationId, deliveryId },
    );
    await safeRecordWorkerDelivery({
      deliveryId,
      eventType: rawEvent,
      action: normalized.action,
      repository: normalized.repositorySlug,
      outcome: "ignored",
      reasonCode: WEBHOOK_REASON_CODES.METADATA_ONLY,
    });
    return {
      normalized,
      dbRepoId: dbRepo?.id,
      scannedFiles: 0,
      vulnerabilitiesFound: 0,
    };
  }

  await recordLatestPullRequestHead(
    `${normalized.provider}:${normalized.repositorySlug}`,
    normalized.prNumber,
    normalized.headSha,
    { redis: redisClient },
  );

  const fileChanges = extractValidFileChanges(payload);
  let vulnerabilitiesFound = 0;

  if (fileChanges.length > 0 && typeof input.scanPullRequest === "function") {
    const findings = await input.scanPullRequest(
      fileChanges,
      [],
      [],
      [],
      dbRepo?.id ?? `${normalized.provider}:${normalized.repositorySlug}`,
    );
    vulnerabilitiesFound = findings.length;

    await safeRecordWorkerDelivery({
      deliveryId,
      eventType: rawEvent,
      action: normalized.action,
      repository: normalized.repositorySlug,
      outcome: "scanned",
      reasonCode: WEBHOOK_REASON_CODES.SCANNED,
    });
  } else {
    log.info(
      `[Worker] Processed ${normalized.provider} PR/MR #${normalized.prNumber} for ${normalized.repositorySlug}@${normalized.headSha} (no inline diff or remote SCM diff client configured)`,
      { correlationId, deliveryId },
    );
    await safeRecordWorkerDelivery({
      deliveryId,
      eventType: rawEvent,
      action: normalized.action,
      repository: normalized.repositorySlug,
      outcome: "ignored",
      reasonCode: WEBHOOK_REASON_CODES.NO_DIFF_CHANGES,
      error: `Remote diff fetch not configured for ${normalized.provider}`,
    });
  }

  if (dbRepo?.userId && typeof db?.auditLog?.create === "function") {
    try {
      await db.auditLog.create({
        data: {
          userId: dbRepo.userId,
          action: "SCM Pull Request Webhook Processed",
          resource: `${normalized.provider}:${normalized.repositorySlug}#${normalized.prNumber}`,
          metadata: {
            provider: normalized.provider,
            action: normalized.action,
            headSha: normalized.headSha,
            deliveryId,
            correlationId,
            scannedFiles: fileChanges.length,
            vulnerabilitiesFound,
          },
        },
      });
    } catch {
      // Audit log write failure should not roll back a completed webhook job.
    }
  }

  return {
    normalized,
    dbRepoId: dbRepo?.id,
    scannedFiles: fileChanges.length,
    vulnerabilitiesFound,
  };
}
