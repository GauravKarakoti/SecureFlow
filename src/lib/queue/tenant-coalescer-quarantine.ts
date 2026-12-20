import {
  evaluateScanJobCoalescing,
  type CoalesceJobCandidate,
  type IncomingScanTarget,
} from "./job-coalescer";

export interface TenantQueuedScanJob extends IncomingScanTarget {
  id: string;
  tenantId: string;
  repositoryId?: string;
  queuedAtMs?: number;
}

export interface TenantCoalescedQueuePlan<T extends TenantQueuedScanJob = TenantQueuedScanJob> {
  scheduledJobs: T[];
  supersededJobIds: string[];
  coalescedDuplicateIds: string[];
}

export type DlqDisposition = "RETRYABLE" | "QUARANTINED";

export interface DlqPoisonPillInput {
  jobId: string;
  attemptCount: number;
  maxAttempts?: number;
  errorCode?: string | null;
  errorMessage?: string | null;
}

export interface DlqPoisonPillClassification {
  jobId: string;
  disposition: DlqDisposition;
  reason: string;
}

const FATAL_ERROR_CODES = new Set([
  "MALFORMED_DIFF",
  "UNSUPPORTED_ARCHIVE",
  "PAYLOAD_TOO_LARGE",
  "SCHEMA_VALIDATION_ERROR",
  "SYNTAX_ABORT",
  "INVALID_WEBHOOK_SIGNATURE",
]);

/**
 * Coalesces superseded head SHAs per PR using `evaluateScanJobCoalescing`
 * and schedules surviving jobs across tenants in round-robin fair-share order.
 */
export function coalesceTenantScanQueue<T extends TenantQueuedScanJob>(
  jobs: readonly T[],
): TenantCoalescedQueuePlan<T> {
  const activeByKey: CoalesceJobCandidate[] = [];
  const activeJobMap = new Map<string, T>();
  const supersededJobIds: string[] = [];
  const coalescedDuplicateIds: string[] = [];

  for (let idx = 0; idx < jobs.length; idx++) {
    const job = jobs[idx]!;
    const evalRes = evaluateScanJobCoalescing(job, activeByKey, { maxActivePerPr: 1 });

    if (evalRes.decision === "COALESCE_EXISTING") {
      coalescedDuplicateIds.push(job.id);
      continue;
    }

    if (evalRes.decision === "SUPERSEDE_PRIOR") {
      for (const oldId of evalRes.supersedeJobIds) {
        supersededJobIds.push(oldId);
        activeJobMap.delete(oldId);
        const oldIdx = activeByKey.findIndex((c) => c.id === oldId);
        if (oldIdx !== -1) activeByKey.splice(oldIdx, 1);
      }
    }

    activeJobMap.set(job.id, job);
    activeByKey.push({
      id: job.id,
      repositoryFullName: job.repositoryFullName ?? job.repositoryId ?? "",
      prNumber: job.prNumber,
      headSha: job.headSha,
      status: "PENDING",
      queuedAtMs: job.queuedAtMs ?? idx,
      seq: idx,
    });
  }

  // Group surviving jobs by tenantId and round-robin interleave for tenant fairness
  const byTenant = new Map<string, T[]>();
  const tenantOrder: string[] = [];
  for (const job of activeJobMap.values()) {
    let list = byTenant.get(job.tenantId);
    if (!list) {
      list = [];
      byTenant.set(job.tenantId, list);
      tenantOrder.push(job.tenantId);
    }
    list.push(job);
  }

  const scheduledJobs: T[] = [];
  let remaining = activeJobMap.size;
  while (remaining > 0) {
    for (const tenantId of tenantOrder) {
      const list = byTenant.get(tenantId)!;
      if (list.length > 0) {
        scheduledJobs.push(list.shift()!);
        remaining -= 1;
      }
    }
  }

  return {
    scheduledJobs,
    supersededJobIds,
    coalescedDuplicateIds,
  };
}

/**
 * Classifies DLQ jobs hitting fatal non-retryable errors or exhausted retry
 * attempts as QUARANTINED so poison pills do not loop indefinitely.
 */
export function classifyDlqPoisonPill(
  input: DlqPoisonPillInput,
): DlqPoisonPillClassification {
  const maxAttempts = Math.max(1, input.maxAttempts ?? 5);
  const code = (input.errorCode ?? "").trim().toUpperCase();
  const msg = (input.errorMessage ?? "").trim();

  if (code && FATAL_ERROR_CODES.has(code)) {
    return {
      jobId: input.jobId,
      disposition: "QUARANTINED",
      reason: `Fatal non-retryable error code '${code}'`,
    };
  }

  if (/corrupt|malformed diff|cannot parse patch/i.test(msg)) {
    return {
      jobId: input.jobId,
      disposition: "QUARANTINED",
      reason: "Fatal non-retryable payload error detected",
    };
  }

  if (input.attemptCount >= maxAttempts) {
    return {
      jobId: input.jobId,
      disposition: "QUARANTINED",
      reason: `Exhausted max retry attempts (${input.attemptCount}/${maxAttempts})`,
    };
  }

  return {
    jobId: input.jobId,
    disposition: "RETRYABLE",
    reason: `Eligible for retry (attempt ${input.attemptCount}/${maxAttempts})`,
  };
}
