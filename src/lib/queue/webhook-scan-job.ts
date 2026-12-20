import crypto from "node:crypto";
import defaultPrisma from "@/lib/prisma";
import { recordLatestPullRequestHead } from "@/lib/scanner/pull-request-head";
import {
  normalizeBitbucketPrEvent,
  normalizeGitLabPrEvent,
  type NormalizedScmPrEvent,
  type ScmProvider,
} from "@/lib/webhooks/scm-pr-normalizer";
import { evaluateScanJobCoalescing } from "./job-coalescer";
export { evaluateScanJobCoalescing } from "./job-coalescer";

export const SCM_PULL_REQUEST_EVENT = "scm_pull_request" as const;

export const DEFAULT_SCAN_JOB_MAX_ATTEMPTS = 3;
export const DEFAULT_SCAN_JOB_LEASE_TIMEOUT_MS = 5 * 60 * 1000;
export const DEFAULT_RETRY_BASE_DELAY_MS = 5_000;
export const MAX_RETRY_DELAY_MS = 60_000;

export type WebhookScanJobStatus = "PENDING" | "RUNNING" | "DONE" | "FAILED";

export interface WebhookCommitTarget {
  repositoryFullName: string | null;
  prNumber: number | null;
  headSha: string | null;
  commitKey: string | null;
  isRerun: boolean;
  provider?: "github" | ScmProvider;
}

export interface ScanJobRecord {
  id: string;
  repositoryId?: string | null;
  pullRequestId?: string | null;
  deliveryId?: string | null;
  correlationId?: string | null;
  repositoryFullName?: string | null;
  prNumber?: number | null;
  headSha?: string | null;
  commitKey?: string | null;
  status: string;
  attempts: number;
  maxAttempts: number;
  nextRetryAt?: Date | null;
  payload?: unknown;
  error?: string | null;
  queuedAt?: Date;
  startedAt?: Date | null;
  processingToken?: string | null;
  leaseExpiresAt?: Date | null;
  completedAt?: Date | null;
  createdAt?: Date;
  updatedAt?: Date;
}

export interface ScanJobDbClient {
  scanJob: {
    findFirst: (args: any) => Promise<ScanJobRecord | null>;
    findUnique: (args: any) => Promise<ScanJobRecord | null>;
    findMany: (args: any) => Promise<ScanJobRecord[]>;
    create: (args: any) => Promise<ScanJobRecord>;
    updateMany: (args: any) => Promise<{ count: number }>;
    update?: (args: any) => Promise<ScanJobRecord>;
  };
}

export interface EnqueueWebhookScanJobInput {
  deliveryId?: string | null;
  correlationId?: string | null;
  event?: string | null;
  payload?: Record<string, unknown> | null;
  maxAttempts?: number;
  db?: ScanJobDbClient;
  now?: () => number;
}

export interface EnqueueWebhookScanJobResult {
  scanJob: ScanJobRecord;
  created: boolean;
  commitDeduplicated: boolean;
}

export interface ClaimWebhookScanJobOptions {
  leaseTimeoutMs?: number;
  processingToken?: string;
  db?: ScanJobDbClient;
  now?: () => number;
  ignoreRetryDelay?: boolean;
  allowRerunOfDone?: boolean;
}

export type ClaimWebhookScanJobResult =
  | {
      claimed: true;
      scanJob: ScanJobRecord;
      processingToken: string;
      leaseExpiresAt: Date;
    }
  | {
      claimed: false;
      reason:
        | "not_found"
        | "already_terminal"
        | "already_claimed"
        | "retry_deferred"
        | "duplicate_commit";
      scanJob?: ScanJobRecord | null;
    };

export interface FailWebhookScanJobOptions {
  retryable?: boolean;
  baseRetryDelayMs?: number;
  db?: ScanJobDbClient;
  now?: () => number;
}

export interface FailWebhookScanJobResult {
  status: "PENDING" | "FAILED" | "UNCHANGED";
  retryable: boolean;
  attempts: number;
  maxAttempts: number;
  nextRetryAt?: Date | null;
}

export interface RecoverStuckJobsOptions {
  db?: ScanJobDbClient;
  leaseTimeoutMs?: number;
  limit?: number;
  now?: () => number;
  onRequeue?: (scanJob: ScanJobRecord) => Promise<void> | void;
}

export interface RecoverStuckJobsResult {
  checked: number;
  requeued: number;
  failed: number;
  requeuedJobIds: string[];
  failedJobIds: string[];
}

export function resolveLeaseTimeoutMs(overrideMs?: number): number {
  if (typeof overrideMs === "number" && Number.isFinite(overrideMs) && overrideMs > 0) {
    return overrideMs;
  }
  const envVal = Number(process.env.SCAN_JOB_LEASE_TIMEOUT_MS);
  if (Number.isFinite(envVal) && envVal > 0) {
    return envVal;
  }
  return DEFAULT_SCAN_JOB_LEASE_TIMEOUT_MS;
}

export function computeRetryBackoffMs(
  attempts: number,
  baseDelayMs = DEFAULT_RETRY_BASE_DELAY_MS,
): number {
  const exponent = Math.max(0, attempts - 1);
  return Math.min(MAX_RETRY_DELAY_MS, baseDelayMs * Math.pow(2, exponent));
}

export function buildWebhookCommitKey(
  repositoryFullName?: string | null,
  prNumber?: number | null,
  headSha?: string | null,
): string | null {
  if (!repositoryFullName || !prNumber || !headSha) {
    return null;
  }
  const normalizedRepo = repositoryFullName.trim().toLowerCase();
  const normalizedSha = headSha.trim().toLowerCase();
  if (!normalizedRepo || !Number.isFinite(prNumber) || !normalizedSha) {
    return null;
  }
  return `pr:${normalizedRepo}#${Math.trunc(prNumber)}@${normalizedSha}`;
}

const PR_SCAN_ACTIONS = new Set([
  "opened",
  "synchronize",
  "reopened",
  "ready_for_review",
  "converted_to_draft",
]);

function extractNormalizedScmTarget(
  event: string,
  payload: Record<string, any>,
): NormalizedScmPrEvent | null {
  if (event === SCM_PULL_REQUEST_EVENT) {
    const normalized = payload.normalized as Partial<NormalizedScmPrEvent> | undefined;
    if (
      normalized &&
      (normalized.provider === "bitbucket" || normalized.provider === "gitlab") &&
      typeof normalized.repositorySlug === "string" &&
      typeof normalized.prNumber === "number" &&
      typeof normalized.headSha === "string" &&
      typeof normalized.action === "string"
    ) {
      return normalized as NormalizedScmPrEvent;
    }
    const provider = payload.provider;
    const rawEvent = typeof payload.rawEvent === "string" ? payload.rawEvent : "";
    if (provider === "bitbucket") {
      return normalizeBitbucketPrEvent(rawEvent || "pullrequest:created", payload);
    }
    if (provider === "gitlab") {
      return normalizeGitLabPrEvent(payload);
    }
    return null;
  }

  if (
    event === "pullrequest:created" ||
    event === "pullrequest:updated" ||
    event === "pullrequest:fulfilled" ||
    event === "pullrequest:rejected"
  ) {
    return normalizeBitbucketPrEvent(event, payload);
  }

  if (event === "Merge Request Hook") {
    return normalizeGitLabPrEvent(payload);
  }

  return null;
}

export function extractWebhookCommitTarget(
  event?: string | null,
  payload?: Record<string, any> | null,
): WebhookCommitTarget {
  if (event && payload) {
    const scmNormalized = extractNormalizedScmTarget(event, payload);
    if (scmNormalized) {
      const commitKey =
        scmNormalized.action === "closed"
          ? null
          : buildWebhookCommitKey(
              `${scmNormalized.provider}:${scmNormalized.repositorySlug}`,
              scmNormalized.prNumber,
              scmNormalized.headSha,
            );
      return {
        repositoryFullName: scmNormalized.repositorySlug,
        prNumber: scmNormalized.prNumber,
        headSha: scmNormalized.headSha,
        commitKey,
        isRerun: false,
        provider: scmNormalized.provider,
      };
    }
  }

  const repoFullName =
    typeof payload?.repository?.full_name === "string" ? payload.repository.full_name : null;

  if (event === "pull_request") {
    const action = typeof payload?.action === "string" ? payload.action : null;
    const rawPrNumber = payload?.pull_request?.number ?? payload?.number;
    const prNumber =
      typeof rawPrNumber === "number" && Number.isFinite(rawPrNumber)
        ? Math.trunc(rawPrNumber)
        : null;
    const headSha =
      typeof payload?.pull_request?.head?.sha === "string" ? payload.pull_request.head.sha : null;
    const commitKey =
      action && !PR_SCAN_ACTIONS.has(action)
        ? null
        : buildWebhookCommitKey(repoFullName, prNumber, headSha);

    return {
      repositoryFullName: repoFullName,
      prNumber,
      headSha,
      commitKey,
      isRerun: false,
    };
  }

  if ((event === "check_run" || event === "check_suite") && payload?.action === "rerequested") {
    const entity = event === "check_run" ? payload?.check_run : payload?.check_suite;
    const firstPr = Array.isArray(entity?.pull_requests) ? entity.pull_requests[0] : null;
    const rawPrNumber = firstPr?.number;
    const prNumber =
      typeof rawPrNumber === "number" && Number.isFinite(rawPrNumber)
        ? Math.trunc(rawPrNumber)
        : null;
    const headSha =
      typeof firstPr?.head?.sha === "string"
        ? firstPr.head.sha
        : typeof entity?.head_sha === "string"
          ? entity.head_sha
          : null;
    return {
      repositoryFullName: repoFullName,
      prNumber,
      headSha,
      commitKey: buildWebhookCommitKey(repoFullName, prNumber, headSha),
      isRerun: true,
    };
  }

  if (event === "issue_comment" && payload?.action === "created" && payload?.issue?.pull_request) {
    const rawPrNumber = payload?.issue?.number;
    const prNumber =
      typeof rawPrNumber === "number" && Number.isFinite(rawPrNumber)
        ? Math.trunc(rawPrNumber)
        : null;
    return {
      repositoryFullName: repoFullName,
      prNumber,
      headSha: null,
      commitKey: null,
      isRerun: true,
    };
  }

  return {
    repositoryFullName: repoFullName,
    prNumber: null,
    headSha: null,
    commitKey: null,
    isRerun: false,
  };
}

function isUniqueConstraintError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code = (err as { code?: string }).code;
  return code === "P2002";
}

function sanitizeErrorMessage(error: unknown): string {
  const message =
    error instanceof Error ? error.message : typeof error === "string" ? error : "Scan job failed";
  return message.slice(0, 1000);
}

/**
 * Persist a durable PENDING ScanJob before returning HTTP 202.
 * Enforces PR-commit deduplication so concurrent deliveries for the same commit
 * reuse the active/completed ScanJob rather than processing twice.
 */
export async function enqueueWebhookScanJob(
  input: EnqueueWebhookScanJobInput,
): Promise<EnqueueWebhookScanJobResult> {
  const db = input.db ?? (defaultPrisma as unknown as ScanJobDbClient);
  const now = new Date((input.now ?? Date.now)());
  const target = extractWebhookCommitTarget(input.event, input.payload ?? null);

  if (
    target.commitKey &&
    target.repositoryFullName &&
    target.prNumber &&
    target.headSha &&
    !target.isRerun
  ) {
    const headTrackingRepo =
      target.provider && target.provider !== "github"
        ? `${target.provider}:${target.repositoryFullName}`
        : target.repositoryFullName;
    await recordLatestPullRequestHead(headTrackingRepo, target.prNumber, target.headSha);
  }

  if (target.commitKey) {
    const dedupStatuses: WebhookScanJobStatus[] = target.isRerun
      ? ["PENDING", "RUNNING"]
      : ["PENDING", "RUNNING", "DONE"];

    const existingForCommit = await db.scanJob.findFirst({
      where: {
        commitKey: target.commitKey,
        status: { in: dedupStatuses },
      },
      orderBy: { createdAt: "desc" },
    });

    if (existingForCommit) {
      const coalesced = evaluateScanJobCoalescing(target, [
        {
          id: existingForCommit.id,
          repositoryFullName: existingForCommit.repositoryFullName,
          prNumber: existingForCommit.prNumber,
          headSha: existingForCommit.headSha,
          status: existingForCommit.status,
          queuedAtMs: existingForCommit.queuedAt?.getTime(),
        },
      ]);
      if (coalesced.decision === "COALESCE_EXISTING" || !target.isRerun) {
        return {
          scanJob: existingForCommit,
          created: false,
          commitDeduplicated: true,
        };
      }
    }
  }

  const maxAttempts =
    typeof input.maxAttempts === "number" && input.maxAttempts > 0
      ? Math.trunc(input.maxAttempts)
      : DEFAULT_SCAN_JOB_MAX_ATTEMPTS;

  try {
    const scanJob = await db.scanJob.create({
      data: {
        deliveryId: input.deliveryId ?? null,
        correlationId: input.correlationId ?? null,
        repositoryFullName: target.repositoryFullName,
        prNumber: target.prNumber,
        headSha: target.headSha,
        commitKey: target.commitKey,
        status: "PENDING",
        attempts: 0,
        maxAttempts,
        queuedAt: now,
        payload: input.payload
          ? {
              event: input.event ?? null,
              deliveryId: input.deliveryId ?? null,
              correlationId: input.correlationId ?? null,
              payload: input.payload,
            }
          : undefined,
      },
    });

    return {
      scanJob,
      created: true,
      commitDeduplicated: false,
    };
  } catch (err) {
    // Handle concurrent insert race against Postgres partial unique index ScanJob_active_commitKey_key
    if (isUniqueConstraintError(err) && target.commitKey) {
      const winner = await db.scanJob.findFirst({
        where: {
          commitKey: target.commitKey,
          status: { in: ["PENDING", "RUNNING"] },
        },
        orderBy: { createdAt: "desc" },
      });
      if (winner) {
        return {
          scanJob: winner,
          created: false,
          commitDeduplicated: true,
        };
      }
    }
    throw err;
  }
}

/**
 * Atomically claim a PENDING ScanJob (PENDING -> RUNNING) and acquire a bounded execution lease.
 * Also guards against two workers running the same PR commit concurrently.
 */
export async function claimWebhookScanJob(
  scanJobId: string,
  options: ClaimWebhookScanJobOptions = {},
): Promise<ClaimWebhookScanJobResult> {
  const db = options.db ?? (defaultPrisma as unknown as ScanJobDbClient);
  const nowMs = (options.now ?? Date.now)();
  const now = new Date(nowMs);
  const leaseTimeoutMs = resolveLeaseTimeoutMs(options.leaseTimeoutMs);
  const leaseExpiresAt = new Date(nowMs + leaseTimeoutMs);
  const processingToken = options.processingToken ?? crypto.randomUUID();

  const existing = await db.scanJob.findUnique({ where: { id: scanJobId } });
  if (!existing) {
    return { claimed: false, reason: "not_found" };
  }

  if (existing.status === "DONE" || existing.status === "FAILED") {
    return { claimed: false, reason: "already_terminal", scanJob: existing };
  }

  if (existing.status !== "PENDING") {
    return { claimed: false, reason: "already_claimed", scanJob: existing };
  }

  if (
    !options.ignoreRetryDelay &&
    existing.nextRetryAt &&
    new Date(existing.nextRetryAt).getTime() > nowMs
  ) {
    return { claimed: false, reason: "retry_deferred", scanJob: existing };
  }

  if (existing.commitKey) {
    const duplicateStatuses: WebhookScanJobStatus[] = options.allowRerunOfDone
      ? ["RUNNING"]
      : ["RUNNING", "DONE"];

    const conflicting = await db.scanJob.findFirst({
      where: {
        id: { not: scanJobId },
        commitKey: existing.commitKey,
        status: { in: duplicateStatuses },
      },
    });

    if (conflicting) {
      await db.scanJob.updateMany({
        where: { id: scanJobId, status: "PENDING" },
        data: {
          status: "DONE",
          completedAt: now,
          error: `Skipped duplicate commit scan (handled by ${conflicting.id})`,
        },
      });
      return { claimed: false, reason: "duplicate_commit", scanJob: existing };
    }
  }

  const updateResult = await db.scanJob.updateMany({
    where: {
      id: scanJobId,
      status: "PENDING",
    },
    data: {
      status: "RUNNING",
      startedAt: now,
      processingToken,
      leaseExpiresAt,
      nextRetryAt: null,
      error: null,
      attempts: { increment: 1 },
    },
  });

  if (updateResult.count === 0) {
    const latest = await db.scanJob.findUnique({ where: { id: scanJobId } });
    return { claimed: false, reason: "already_claimed", scanJob: latest };
  }

  const claimedJob = (await db.scanJob.findUnique({ where: { id: scanJobId } })) ?? {
    ...existing,
    status: "RUNNING",
    startedAt: now,
    processingToken,
    leaseExpiresAt,
    attempts: (existing.attempts ?? 0) + 1,
  };

  return {
    claimed: true,
    scanJob: claimedJob,
    processingToken,
    leaseExpiresAt,
  };
}

export async function renewWebhookScanJobLease(
  scanJobId: string,
  processingToken: string,
  options: { leaseTimeoutMs?: number; db?: ScanJobDbClient; now?: () => number } = {},
): Promise<boolean> {
  const db = options.db ?? (defaultPrisma as unknown as ScanJobDbClient);
  const nowMs = (options.now ?? Date.now)();
  const leaseExpiresAt = new Date(nowMs + resolveLeaseTimeoutMs(options.leaseTimeoutMs));
  const res = await db.scanJob.updateMany({
    where: {
      id: scanJobId,
      status: "RUNNING",
      processingToken,
    },
    data: { leaseExpiresAt },
  });
  return res.count > 0;
}

export async function completeWebhookScanJob(
  scanJobId: string,
  processingToken?: string | null,
  options: {
    db?: ScanJobDbClient;
    now?: () => number;
    repositoryId?: string | null;
    pullRequestId?: string | null;
    vulnerabilitiesFound?: number;
  } = {},
): Promise<boolean> {
  const db = options.db ?? (defaultPrisma as unknown as ScanJobDbClient);
  const now = new Date((options.now ?? Date.now)());
  const where: Record<string, unknown> = {
    id: scanJobId,
    status: "RUNNING",
  };
  if (processingToken) {
    where.processingToken = processingToken;
  }

  const res = await db.scanJob.updateMany({
    where,
    data: {
      status: "DONE",
      completedAt: now,
      leaseExpiresAt: null,
      processingToken: null,
      error: null,
      ...(options.repositoryId ? { repositoryId: options.repositoryId } : {}),
      ...(options.pullRequestId ? { pullRequestId: options.pullRequestId } : {}),
      ...(typeof options.vulnerabilitiesFound === "number"
        ? { vulnerabilitiesFound: options.vulnerabilitiesFound }
        : {}),
    },
  });

  return res.count > 0;
}

/**
 * Handle a failed RUNNING ScanJob: transition back to PENDING with exponential backoff
 * while attempts < maxAttempts, or to terminal FAILED once retry budget is exhausted.
 */
export async function failWebhookScanJob(
  scanJobId: string,
  error: unknown,
  processingToken?: string | null,
  options: FailWebhookScanJobOptions = {},
): Promise<FailWebhookScanJobResult> {
  const db = options.db ?? (defaultPrisma as unknown as ScanJobDbClient);
  const nowMs = (options.now ?? Date.now)();
  const now = new Date(nowMs);
  const existing = await db.scanJob.findUnique({ where: { id: scanJobId } });

  if (!existing || existing.status !== "RUNNING") {
    return {
      status: "UNCHANGED",
      retryable: false,
      attempts: existing?.attempts ?? 0,
      maxAttempts: existing?.maxAttempts ?? DEFAULT_SCAN_JOB_MAX_ATTEMPTS,
    };
  }

  if (processingToken && existing.processingToken && existing.processingToken !== processingToken) {
    return {
      status: "UNCHANGED",
      retryable: false,
      attempts: existing.attempts,
      maxAttempts: existing.maxAttempts,
    };
  }

  const canRetry = options.retryable !== false && existing.attempts < existing.maxAttempts;
  const sanitizedError = sanitizeErrorMessage(error);
  const where: Record<string, unknown> = {
    id: scanJobId,
    status: "RUNNING",
  };
  if (processingToken) {
    where.processingToken = processingToken;
  }

  if (canRetry) {
    const delayMs = computeRetryBackoffMs(existing.attempts, options.baseRetryDelayMs);
    const nextRetryAt = new Date(nowMs + delayMs);
    const res = await db.scanJob.updateMany({
      where,
      data: {
        status: "PENDING",
        processingToken: null,
        leaseExpiresAt: null,
        nextRetryAt,
        error: sanitizedError,
      },
    });
    if (res.count === 0) {
      return {
        status: "UNCHANGED",
        retryable: false,
        attempts: existing.attempts,
        maxAttempts: existing.maxAttempts,
      };
    }
    return {
      status: "PENDING",
      retryable: true,
      attempts: existing.attempts,
      maxAttempts: existing.maxAttempts,
      nextRetryAt,
    };
  }

  const res = await db.scanJob.updateMany({
    where,
    data: {
      status: "FAILED",
      completedAt: now,
      processingToken: null,
      leaseExpiresAt: null,
      nextRetryAt: null,
      error: sanitizedError,
    },
  });

  return {
    status: res.count > 0 ? "FAILED" : "UNCHANGED",
    retryable: false,
    attempts: existing.attempts,
    maxAttempts: existing.maxAttempts,
  };
}

/**
 * Recover ScanJobs stranded in RUNNING after a worker crash or timeout.
 * Retryable jobs transition back to PENDING and are passed to onRequeue;
 * exhausted jobs transition to terminal FAILED.
 */
export async function recoverStuckRunningScanJobs(
  options: RecoverStuckJobsOptions = {},
): Promise<RecoverStuckJobsResult> {
  const db = options.db ?? (defaultPrisma as unknown as ScanJobDbClient);
  const nowMs = (options.now ?? Date.now)();
  const now = new Date(nowMs);
  const leaseTimeoutMs = resolveLeaseTimeoutMs(options.leaseTimeoutMs);
  const staleBefore = new Date(nowMs - leaseTimeoutMs);
  const limit = options.limit ?? 50;

  const stuckJobs = await db.scanJob.findMany({
    where: {
      status: "RUNNING",
      OR: [
        { leaseExpiresAt: { lte: now } },
        { leaseExpiresAt: null, startedAt: { lte: staleBefore } },
      ],
    },
    orderBy: { startedAt: "asc" },
    take: limit,
  });

  const result: RecoverStuckJobsResult = {
    checked: stuckJobs.length,
    requeued: 0,
    failed: 0,
    requeuedJobIds: [],
    failedJobIds: [],
  };

  for (const job of stuckJobs) {
    const guardWhere = {
      id: job.id,
      status: "RUNNING",
      ...(job.processingToken !== undefined ? { processingToken: job.processingToken } : {}),
    };

    if (job.attempts < job.maxAttempts) {
      const updated = await db.scanJob.updateMany({
        where: guardWhere,
        data: {
          status: "PENDING",
          processingToken: null,
          leaseExpiresAt: null,
          nextRetryAt: now,
          error: "Recovered stuck job after RUNNING timeout",
        },
      });
      if (updated.count > 0) {
        result.requeued += 1;
        result.requeuedJobIds.push(job.id);
        if (options.onRequeue) {
          await options.onRequeue({
            ...job,
            status: "PENDING",
            processingToken: null,
            leaseExpiresAt: null,
            nextRetryAt: now,
          });
        }
      }
    } else {
      const updated = await db.scanJob.updateMany({
        where: guardWhere,
        data: {
          status: "FAILED",
          completedAt: now,
          processingToken: null,
          leaseExpiresAt: null,
          nextRetryAt: null,
          error: "Exceeded max attempts after RUNNING timeout",
        },
      });
      if (updated.count > 0) {
        result.failed += 1;
        result.failedJobIds.push(job.id);
      }
    }
  }

  return result;
}
