/**
 * Weighted PR scan priority scheduler & stalled-job lock watchdog (#2785).
 */
import {
  computeAntiStarvationPriorityWithAging,
  evaluateWatchdogSweepBatch,
  type WatchdogSweepEntry,
  type WatchdogSweepJobInput,
} from "./coalesce-aging-guard";

export interface ScanPriorityInput {
  fileCount: number;
  baseRef?: string | null;
  queuedWaitMs?: number;
}

export interface StalledJobEvaluationInput {
  status: "PENDING" | "PROCESSING" | "COMPLETED" | "FAILED";
  startedAtMs: number | null;
  nowMs?: number;
  leaseTtlMs?: number;
  attemptsMade: number;
  maxAttempts?: number;
}

export type WatchdogAction =
  | { action: "NOOP"; reason: string }
  | { action: "RETRY"; nextStatus: "PENDING"; delayMs: number; reason: string }
  | { action: "DEAD_LETTER"; nextStatus: "FAILED"; reason: string };

const PROTECTED_BRANCH_RE = /^(?:main|master|production|release\/.+|hotfix\/.+)$/i;

/**
 * Computes BullMQ job priority (1 = highest, 20 = lowest).
 * Small PRs and protected target branches get highest priority, while
 * anti-starvation aging boosts jobs that have waited in the queue.
 */
export function calculateScanJobPriority(input: ScanPriorityInput): number {
  const files = Math.max(0, Math.floor(input.fileCount));
  const baseRef = (input.baseRef ?? "").trim();
  const waitMs = Math.max(0, input.queuedWaitMs ?? 0);

  let priority = 5;

  if (files <= 10) {
    priority -= 2;
  } else if (files > 100) {
    priority += 6;
  } else if (files > 30) {
    priority += 3;
  }

  if (PROTECTED_BRANCH_RE.test(baseRef)) {
    priority -= 2;
  }

  return computeAntiStarvationPriorityWithAging({
    basePriority: priority,
    queuedWaitMs: waitMs,
    maxAgingBoost: 4,
    attemptsMade: 0,
  });
}

export function computeWatchdogBackoffMs(
  attemptsMade: number,
  baseDelayMs = 2_000,
  maxDelayMs = 60_000,
): number {
  const exp = Math.max(0, Math.floor(attemptsMade));
  return Math.min(maxDelayMs, baseDelayMs * Math.pow(2, exp));
}

export function evaluateStalledScanJob(
  input: StalledJobEvaluationInput,
): WatchdogAction {
  if (input.status !== "PROCESSING" || input.startedAtMs === null) {
    return { action: "NOOP", reason: "Job is not in active PROCESSING state." };
  }

  const nowMs = input.nowMs ?? Date.now();
  const leaseTtlMs = input.leaseTtlMs ?? 120_000;
  const maxAttempts = input.maxAttempts ?? 3;
  const elapsedMs = nowMs - input.startedAtMs;

  if (elapsedMs <= leaseTtlMs) {
    return { action: "NOOP", reason: "Worker lease is still active." };
  }

  if (input.attemptsMade >= maxAttempts) {
    return {
      action: "DEAD_LETTER",
      nextStatus: "FAILED",
      reason: `Worker lease expired after ${elapsedMs}ms and exhausted ${maxAttempts} attempts.`,
    };
  }

  return {
    action: "RETRY",
    nextStatus: "PENDING",
    delayMs: computeWatchdogBackoffMs(input.attemptsMade),
    reason: `Worker lease expired after ${elapsedMs}ms; scheduling bounded retry.`,
  };
}

/**
 * Evaluates a batch of stalled scan jobs using anti-starvation priority aging
 * and lease-expiry dead-letter rules.
 */
export function sweepStalledScanJobs(
  jobs: readonly WatchdogSweepJobInput[],
  nowMs: number = Date.now(),
): WatchdogSweepEntry[] {
  return evaluateWatchdogSweepBatch(jobs, nowMs);
}
