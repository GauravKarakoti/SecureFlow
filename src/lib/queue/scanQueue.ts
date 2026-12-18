/**
 * Scan Queue — Redis/BullMQ job queue for repository vulnerability scans.
 *
 * Offloads scan requests from Next.js API routes to background workers,
 * preventing event loop blocking and HTTP gateway timeouts on large repos.
 *
 * Usage:
 *   import { enqueueScan, getScanJobStatus } from '@/lib/queue/scanQueue';
 *   const job = await enqueueScan({ repositoryId, pullRequestData, fileChanges });
 *   const status = await getScanJobStatus(job.id);
 */

import { createHash } from "node:crypto";
import { Queue, Job } from "bullmq";
import { redis } from "./redis";
import prisma from "@/lib/prisma";
import type { ScanJobStatus } from "@prisma/client";

// --- Job data types ---

import {
  calculateScanJobPriority,
  evaluateStalledScanJob,
} from "./priority-watchdog";

export { calculateScanJobPriority, evaluateStalledScanJob };

export interface ScanJobData {
  /** The database ScanJob ID (used for progress tracking). */
  scanJobId: string;
  /** Repository database ID. */
  repositoryId: string;
  /** GitHub installation ID for API access. */
  installationId: number | string;
  /** Repository full name (owner/repo). */
  repositoryFullName: string;
  /** PR number. */
  prNumber: number;
  /** Head SHA for check runs. */
  headSha: string;
  /**
   * Branch the pull request merges into. `.secureflowignore` is read from here,
   * never from `headSha`, which the pull request's author controls. When absent
   * the scan engine looks it up from the pull request.
   */
  baseRef?: string;
  /** File changes to scan (filename + patch). */
  fileChanges: Array<{ filename: string; patch: string }>;
  /** Active policy descriptions. */
  activePolicies: Array<{ description: string; [key: string]: unknown }>;
  /** Custom ignore patterns from .secureflowignore. */
  customIgnores: string[];
  /** Custom placeholder strings for false positive filtering. */
  customPlaceholders: string[];
  /** User ID for audit logging. */
  userId?: string;
  /** Correlation ID for distributed tracing across webhook, queue, and worker (#1537). */
  correlationId?: string;
  /** OpenTelemetry W3C trace context carrier for distributed trace propagation (#1897). */
  traceContext?: Record<string, string>;
  /** GitHub webhook delivery ID if triggered via webhook. */
  deliveryId?: string | null;
  /** Files not scanned (e.g. binary or diff too large / unpatched) with reasons (#2015). */
  skippedFiles?: Array<{ filename: string; reason: string }>;
  /** When true, runs deterministic security rules only without LLM calls (#2135). */
  deterministicOnly?: boolean;
}

// --- Queue setup ---

const SCAN_QUEUE_NAME = "vulnerability-scans";
const SCAN_DLQ_NAME = "vulnerability-scans-dlq";

export const scanQueue = new Queue<ScanJobData>(SCAN_QUEUE_NAME, {
  connection: redis as any,
  defaultJobOptions: {
    attempts: 2,
    backoff: {
      type: "exponential",
      delay: 10_000,
    },
    removeOnComplete: { age: 86_400 }, // 24 hours
    removeOnFail: { age: 172_800 }, // 48 hours
  },
});

export const scanDLQ = new Queue(SCAN_DLQ_NAME, {
  connection: redis as any,
});

// --- Enqueue ---

export interface EnqueueScanOptions {
  jobId?: string;
}
/**
 * Persist one scan row per logical request. BullMQ independently deduplicates
 * the delivery by that row ID, so a retry can repair a DB-only enqueue.
 */
export async function enqueueScan(
  data: ScanJobData,
  options: EnqueueScanOptions = {},
): Promise<{ jobId: string; scanJobId: string }> {
  const canonicalize = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(canonicalize);
    if (!value || typeof value !== "object") return value;
    return Object.fromEntries(
      Object.entries(value)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([key, entry]) => [key, canonicalize(entry)]),
    );
  };
  const identity = [
    data.repositoryId,
    String(data.installationId),
    data.repositoryFullName.toLowerCase(),
    data.prNumber,
    data.headSha.toLowerCase(),
    data.baseRef,
    data.userId,
    data.fileChanges,
    data.activePolicies,
    data.customIgnores,
    data.customPlaceholders,
    data.skippedFiles,
    options.jobId,
  ];
  const digest = createHash("sha256")
    .update(JSON.stringify(canonicalize(identity)))
    .digest("hex");
  const scanJobId = `scan-${digest}`;
  const jobId = scanJobId;
  await prisma.scanJob.createMany({
    data: {
      id: scanJobId,
      repositoryId: data.repositoryId || null,
      totalFiles: data.fileChanges.length,
    },
    skipDuplicates: true,
  });
  const row = await prisma.scanJob.findUniqueOrThrow({
    where: { id: scanJobId },
    select: { status: true },
  });
  if (row.status === "COMPLETED" || row.status === "PROCESSING") return { jobId, scanJobId };

  // A failed scan needs an explicit rescan identity. A failed *enqueue* keeps
  // its pending row and can be repaired by submitting the same request again.
  if (row.status === "FAILED") return { jobId, scanJobId };

  await scanQueue.add(
    "scan-repository",
    {
      ...data,
      scanJobId,
      correlationId: data.correlationId || crypto.randomUUID(),
    },
    {
      jobId,
      priority: calculateScanJobPriority({
        fileCount: data.fileChanges.length,
        baseRef: data.baseRef,
      }),
    },
  );

  return { jobId, scanJobId };
}

// --- Status tracking ---

export interface ScanJobStatusInfo {
  scanJobId: string;
  status: ScanJobStatus;
  totalFiles: number;
  scannedFiles: number;
  vulnerabilitiesFound: number;
  riskScore: number | null;
  policyDecision: string | null;
  error: string | null;
  queuedAt: Date;
  startedAt: Date | null;
  completedAt: Date | null;
  /** Progress percentage (0-100). */
  progress: number;
}

/**
 * Get the status of a scan job from the database.
 */
export async function getScanJobStatus(scanJobId: string): Promise<ScanJobStatusInfo | null> {
  const job = await prisma.scanJob.findUnique({
    where: { id: scanJobId },
  });

  if (!job) return null;

  const progress = job.totalFiles > 0 ? Math.round((job.scannedFiles / job.totalFiles) * 100) : 0;

  return {
    scanJobId: job.id,
    status: job.status,
    totalFiles: job.totalFiles,
    scannedFiles: job.scannedFiles,
    vulnerabilitiesFound: job.vulnerabilitiesFound,
    riskScore: job.riskScore,
    policyDecision: job.policyDecision,
    error: job.error,
    queuedAt: job.queuedAt,
    startedAt: job.startedAt,
    completedAt: job.completedAt,
    progress,
  };
}

/**
 * Update scan job progress in the database.
 */
export async function updateScanJobProgress(
  scanJobId: string,
  updates: {
    scannedFiles?: number;
    vulnerabilitiesFound?: number;
    status?: ScanJobStatus;
    error?: string | null;
    riskScore?: number;
    // The Prisma `PolicyDecision` members, not the scanner's phrasing. Typed as
    // `string` this accepted `'REVIEW REQUIRED'`, which Postgres then rejected
    // and the caller's `catch` turned into a FAILED job (#747).
    policyDecision?: "PASS" | "REVIEW" | "BLOCK";
    startedAt?: Date;
    completedAt?: Date | null;
  },
): Promise<void> {
  await prisma.scanJob.update({
    where: { id: scanJobId },
    data: updates,
  });
}

/**
 * Get the BullMQ job by its ID.
 */
export async function getBullMQJob(jobId: string): Promise<Job<ScanJobData> | null> {
  // BullMQ answers `undefined` for an unknown id; the declared return type says
  // `null`. Normalised here rather than widened in the signature, so callers
  // have one absent value to test for instead of two.
  return (await scanQueue.getJob(jobId)) ?? null;
}

/**
 * Get queue metrics for monitoring.
 */
export async function getScanQueueMetrics(): Promise<{
  waiting: number;
  active: number;
  completed: number;
  failed: number;
  delayed: number;
}> {
  const [waiting, active, completed, failed, delayed] = await Promise.all([
    scanQueue.getWaitingCount(),
    scanQueue.getActiveCount(),
    scanQueue.getCompletedCount(),
    scanQueue.getFailedCount(),
    scanQueue.getDelayedCount(),
  ]);

  return { waiting, active, completed, failed, delayed };
}
