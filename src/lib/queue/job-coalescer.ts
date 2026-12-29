export type CoalesceDecision = "ENQUEUE" | "COALESCE_EXISTING" | "SUPERSEDE_PRIOR";
import {
  coalesceTenantScanQueue,
  type TenantCoalescedQueuePlan,
  type TenantQueuedScanJob,
} from "./tenant-coalescer-quarantine";
import {
  buildPrCoalesceLockKey,
  detectSupersededQueueBatch,
  type SupersededBatchResult,
} from "./coalesce-aging-guard";

export interface CoalesceJobCandidate {
  id: string;
  repositoryFullName?: string | null;
  prNumber?: number | null;
  headSha?: string | null;
  status: string;
  queuedAtMs?: number;
  seq?: number;
}

export interface IncomingScanTarget {
  repositoryFullName?: string | null;
  prNumber?: number | null;
  headSha?: string | null;
  isRerun?: boolean;
}

export interface CoalesceEvaluationResult {
  decision: CoalesceDecision;
  coalesceTargetId: string | null;
  supersedeJobIds: string[];
  activeCountForPr: number;
  maxActivePerPr: number;
  reason: string;
}

const ACTIVE_STATUSES = new Set(["PENDING", "RUNNING"]);

function samePr(
  a: { repositoryFullName?: string | null; prNumber?: number | null },
  b: { repositoryFullName?: string | null; prNumber?: number | null },
): boolean {
  const keyA = buildPrCoalesceLockKey(a.repositoryFullName, a.prNumber);
  const keyB = buildPrCoalesceLockKey(b.repositoryFullName, b.prNumber);
  return keyA !== null && keyA === keyB;
}

export function evaluateScanJobCoalescing(
  incoming: IncomingScanTarget,
  existingJobs: readonly CoalesceJobCandidate[],
  options: { maxActivePerPr?: number } = {},
): CoalesceEvaluationResult {
  const maxActivePerPr = Math.max(1, Math.floor(options.maxActivePerPr ?? 1));
  const activeForPr = existingJobs
    .filter((j) => ACTIVE_STATUSES.has(String(j.status).toUpperCase()) && samePr(incoming, j))
    .sort((a, b) => {
      const tDiff = (b.queuedAtMs ?? 0) - (a.queuedAtMs ?? 0);
      if (tDiff !== 0) return tDiff;
      const sDiff = (b.seq ?? 0) - (a.seq ?? 0);
      if (sDiff !== 0) return sDiff;
      return a.id.localeCompare(b.id);
    });

  if (activeForPr.length === 0) {
    return {
      decision: "ENQUEUE",
      coalesceTargetId: null,
      supersedeJobIds: [],
      activeCountForPr: 0,
      maxActivePerPr,
      reason: "No active scan jobs for this pull request",
    };
  }

  if (incoming.headSha) {
    const matchingSha = activeForPr.find((j) => j.headSha === incoming.headSha);
    if (matchingSha && !incoming.isRerun) {
      return {
        decision: "COALESCE_EXISTING",
        coalesceTargetId: matchingSha.id,
        supersedeJobIds: [],
        activeCountForPr: activeForPr.length,
        maxActivePerPr,
        reason: `Active job ${matchingSha.id} already covers headSha ${incoming.headSha}`,
      };
    }
  }

  const supersedeJobIds = activeForPr
    .filter((j) => !incoming.headSha || j.headSha !== incoming.headSha)
    .map((j) => j.id);

  if (supersedeJobIds.length > 0 && activeForPr.length >= maxActivePerPr) {
    return {
      decision: "SUPERSEDE_PRIOR",
      coalesceTargetId: null,
      supersedeJobIds,
      activeCountForPr: activeForPr.length,
      maxActivePerPr,
      reason: `Newer headSha supersedes ${supersedeJobIds.length} stale active job(s)`,
    };
  }

  return {
    decision: "ENQUEUE",
    coalesceTargetId: null,
    supersedeJobIds: [],
    activeCountForPr: activeForPr.length,
    maxActivePerPr,
    reason: "Enqueuing within per-PR concurrency budget",
  };
}

/**
 * Coalesces superseded commits per PR and interleaves surviving scan jobs
 * across tenants in round-robin fair-share order.
 */
export function coalesceAndFairOrderTenantJobs<T extends TenantQueuedScanJob>(
  jobs: readonly T[],
): TenantCoalescedQueuePlan<T> {
  return coalesceTenantScanQueue(jobs);
}

/**
 * Coalesces a batch of queued/active PR scan jobs into retained newest commits,
 * superseded older SHAs, and redundant same-SHA duplicates.
 */
export function coalesceSupersededPrBatch<T extends CoalesceJobCandidate>(
  jobs: readonly T[],
): SupersededBatchResult<T> {
  return detectSupersededQueueBatch(jobs);
}
