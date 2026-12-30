export interface QueueCoalesceItemLike {
  id: string;
  repositoryFullName?: string | null;
  prNumber?: number | null;
  headSha?: string | null;
  status: string;
  queuedAtMs?: number;
  seq?: number;
}

export interface SupersededBatchResult<T extends QueueCoalesceItemLike> {
  retained: T[];
  superseded: T[];
  duplicateSameSha: T[];
}

export interface WatchdogSweepJobInput {
  id: string;
  status: "PENDING" | "PROCESSING" | "COMPLETED" | "FAILED";
  startedAtMs: number | null;
  leaseTtlMs?: number;
  attemptsMade: number;
  maxAttempts?: number;
  queuedAtMs?: number;
  basePriority?: number;
}

export interface WatchdogSweepEntry {
  id: string;
  verdict: "HEALTHY" | "REQUEUE_AGED" | "DEAD_LETTER_EXHAUSTED";
  nextPriority: number | null;
  delayMs: number;
  reason: string;
}

const ACTIVE_QUEUE_STATUSES = new Set(["PENDING", "RUNNING", "PROCESSING"]);

/**
 * Produces a normalized case-insensitive PR coalescing lock key (`owner/repo#pr`).
 */
export function buildPrCoalesceLockKey(
  repositoryFullName?: string | null,
  prNumber?: number | null,
): string | null {
  if (!repositoryFullName || typeof prNumber !== "number" || !Number.isFinite(prNumber)) {
    return null;
  }
  const cleanRepo = repositoryFullName.trim().toLowerCase();
  if (!cleanRepo) return null;
  return `${cleanRepo}#${Math.floor(prNumber)}`;
}

/**
 * Groups active PR jobs by canonical PR key and partitions out superseded older
 * commits and redundant same-SHA duplicates while retaining the newest active job.
 */
export function detectSupersededQueueBatch<T extends QueueCoalesceItemLike>(
  jobs: readonly T[],
): SupersededBatchResult<T> {
  const retained: T[] = [];
  const superseded: T[] = [];
  const duplicateSameSha: T[] = [];

  const byPr = new Map<string, T[]>();
  for (const job of jobs) {
    const key = buildPrCoalesceLockKey(job.repositoryFullName, job.prNumber);
    if (!key || !ACTIVE_QUEUE_STATUSES.has(String(job.status).toUpperCase())) {
      retained.push(job);
      continue;
    }
    const bucket = byPr.get(key);
    if (bucket) bucket.push(job);
    else byPr.set(key, [job]);
  }

  for (const bucket of byPr.values()) {
    const sorted = [...bucket].sort((a, b) => {
      const tDiff = (b.queuedAtMs ?? 0) - (a.queuedAtMs ?? 0);
      if (tDiff !== 0) return tDiff;
      const sDiff = (b.seq ?? 0) - (a.seq ?? 0);
      if (sDiff !== 0) return sDiff;
      return b.id.localeCompare(a.id);
    });

    const winner = sorted[0]!;
    retained.push(winner);

    for (let i = 1; i < sorted.length; i++) {
      const candidate = sorted[i]!;
      if (winner.headSha && candidate.headSha && winner.headSha === candidate.headSha) {
        duplicateSameSha.push(candidate);
      } else {
        superseded.push(candidate);
      }
    }
  }

  return { retained, superseded, duplicateSameSha };
}

/**
 * Computes bounded BullMQ priority (`1` = highest, `20` = lowest) with
 * deterministic anti-starvation queue-wait aging and bounded retry dampening.
 */
export function computeAntiStarvationPriorityWithAging(input: {
  basePriority: number;
  queuedWaitMs?: number;
  agingStepMs?: number;
  maxAgingBoost?: number;
  attemptsMade?: number;
  retryPenaltyPerAttempt?: number;
}): number {
  const waitMs = Math.max(0, input.queuedWaitMs ?? 0);
  const agingStepMs = Math.max(1_000, input.agingStepMs ?? 60_000);
  const maxAgingBoost = Math.max(0, Math.floor(input.maxAgingBoost ?? 4));
  const attempts = Math.max(0, Math.floor(input.attemptsMade ?? 0));
  const retryPenalty = Math.max(0, Math.floor(input.retryPenaltyPerAttempt ?? 1));

  const agingBoost = Math.min(maxAgingBoost, Math.floor(waitMs / agingStepMs));
  const effective = Math.round(input.basePriority) - agingBoost + attempts * retryPenalty;
  return Math.max(1, Math.min(20, effective));
}

/**
 * Sweeps a batch of worker jobs against their lease TTLs, assigning boosted
 * aging priority on stalled retries and dead-lettering exhausted jobs.
 */
export function evaluateWatchdogSweepBatch(
  jobs: readonly WatchdogSweepJobInput[],
  nowMs: number = Date.now(),
): WatchdogSweepEntry[] {
  return jobs.map((job) => {
    if (job.status !== "PROCESSING" || job.startedAtMs === null) {
      return {
        id: job.id,
        verdict: "HEALTHY",
        nextPriority: null,
        delayMs: 0,
        reason: "Job not actively holding a worker lease.",
      };
    }

    const leaseTtlMs = Math.max(1_000, job.leaseTtlMs ?? 120_000);
    const maxAttempts = Math.max(1, job.maxAttempts ?? 3);
    const elapsedMs = nowMs - job.startedAtMs;

    if (elapsedMs <= leaseTtlMs) {
      return {
        id: job.id,
        verdict: "HEALTHY",
        nextPriority: null,
        delayMs: 0,
        reason: "Worker lease active.",
      };
    }

    if (job.attemptsMade >= maxAttempts) {
      return {
        id: job.id,
        verdict: "DEAD_LETTER_EXHAUSTED",
        nextPriority: null,
        delayMs: 0,
        reason: `Stalled for ${elapsedMs}ms and exceeded maxAttempts (${job.attemptsMade}/${maxAttempts}).`,
      };
    }

    const waitedMs = job.queuedAtMs ? Math.max(elapsedMs, nowMs - job.queuedAtMs) : elapsedMs;
    const nextPriority = computeAntiStarvationPriorityWithAging({
      basePriority: job.basePriority ?? 6,
      queuedWaitMs: waitedMs,
      attemptsMade: job.attemptsMade,
      maxAgingBoost: 5,
      retryPenaltyPerAttempt: 1,
    });
    const delayMs = Math.min(60_000, 2_000 * Math.pow(2, Math.max(0, job.attemptsMade)));

    return {
      id: job.id,
      verdict: "REQUEUE_AGED",
      nextPriority,
      delayMs,
      reason: `Worker lease expired (${elapsedMs}ms > ${leaseTtlMs}ms); requeueing with aged priority ${nextPriority}.`,
    };
  });
}
