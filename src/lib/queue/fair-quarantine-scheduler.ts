export interface WeightedJob<T = unknown> {
  id: string;
  tenantId: string;
  cost?: number;
  payload: T;
}

export class WeightedTenantScheduler<T = unknown> {
  private readonly baseQuantum: number;
  private readonly queues = new Map<string, WeightedJob<T>[]>();
  private readonly deficits = new Map<string, number>();
  private readonly weights = new Map<string, number>();
  private readonly tenantOrder: string[] = [];
  private cursor = 0;

  constructor(baseQuantum = 1) {
    this.baseQuantum = Math.max(1, baseQuantum);
  }

  setTenantWeight(tenantId: string, weight: number): void {
    this.weights.set(tenantId, Math.max(1, Math.floor(weight)));
  }

  enqueue(job: WeightedJob<T>): void {
    let queue = this.queues.get(job.tenantId);
    if (!queue) {
      queue = [];
      this.queues.set(job.tenantId, queue);
      this.deficits.set(job.tenantId, 0);
      this.tenantOrder.push(job.tenantId);
    }
    queue.push(job);
  }

  dequeueNext(): WeightedJob<T> | null {
    const activeTenants = this.tenantOrder.filter(
      (t) => (this.queues.get(t)?.length ?? 0) > 0,
    );
    if (activeTenants.length === 0) return null;

    // Bounded scan across DRR rounds so any positive-cost job is eventually dispatched
    for (let round = 0; round < activeTenants.length * 4; round++) {
      const idx = this.cursor % this.tenantOrder.length;
      this.cursor = (this.cursor + 1) % this.tenantOrder.length;
      const tenantId = this.tenantOrder[idx]!;
      const queue = this.queues.get(tenantId);
      if (!queue || queue.length === 0) {
        this.deficits.set(tenantId, 0);
        continue;
      }

      const weight = this.weights.get(tenantId) ?? 1;
      const currentDeficit = (this.deficits.get(tenantId) ?? 0) + weight * this.baseQuantum;
      const head = queue[0]!;
      const cost = Math.max(1, head.cost ?? 1);

      if (currentDeficit >= cost) {
        this.deficits.set(tenantId, currentDeficit - cost);
        return queue.shift() ?? null;
      }
      this.deficits.set(tenantId, currentDeficit);
    }

    return null;
  }

  pendingCount(tenantId?: string): number {
    if (tenantId) return this.queues.get(tenantId)?.length ?? 0;
    let total = 0;
    for (const q of this.queues.values()) total += q.length;
    return total;
  }
}

export interface QuarantineDecision {
  quarantined: boolean;
  retryable: boolean;
  classification: "POISON_PILL" | "TRANSIENT_EXHAUSTED" | "RETRYABLE";
  reason: string;
}

const POISON_PILL_PATTERNS = [
  /INVALID_PAYLOAD/i,
  /UNSUPPORTED_ARCHIVE/i,
  /SCHEMA_VALIDATION/i,
  /OOM_KILLED/i,
  /SYNTAX_ERROR/i,
  /\b4(?:00|01|03|04|22)\b/,
];

export class PoisonPillQuarantineRegistry {
  private readonly quarantinedJobs = new Map<
    string,
    { jobId: string; reason: string; quarantinedAtMs: number }
  >();

  evaluateFailure(
    jobId: string,
    errorMessage: string,
    attemptsMade: number,
    maxAttempts = 3,
    nowMs = Date.now(),
  ): QuarantineDecision {
    const isPoison = POISON_PILL_PATTERNS.some((re) => re.test(errorMessage));
    if (isPoison) {
      this.quarantinedJobs.set(jobId, {
        jobId,
        reason: errorMessage,
        quarantinedAtMs: nowMs,
      });
      return {
        quarantined: true,
        retryable: false,
        classification: "POISON_PILL",
        reason: errorMessage,
      };
    }

    if (attemptsMade >= Math.max(1, maxAttempts)) {
      this.quarantinedJobs.set(jobId, {
        jobId,
        reason: errorMessage,
        quarantinedAtMs: nowMs,
      });
      return {
        quarantined: true,
        retryable: false,
        classification: "TRANSIENT_EXHAUSTED",
        reason: errorMessage,
      };
    }

    return {
      quarantined: false,
      retryable: true,
      classification: "RETRYABLE",
      reason: errorMessage,
    };
  }

  isQuarantined(jobId: string): boolean {
    return this.quarantinedJobs.has(jobId);
  }

  listQuarantined(): Array<{ jobId: string; reason: string; quarantinedAtMs: number }> {
    return Array.from(this.quarantinedJobs.values());
  }
}
