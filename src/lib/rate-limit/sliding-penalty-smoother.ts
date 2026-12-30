export interface SubWindowBucket {
  slot: number;
  count: number;
}

export interface PenaltyState {
  strikes: number;
  multiplier: number;
  lastViolationAt: number;
  lastCleanCheckAt: number;
}

export interface SmootherDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  weightedCount: number;
  penaltyMultiplier: number;
  retryAfterSeconds: number;
  resetAt: number;
}

export interface SlidingPenaltySmootherOptions {
  limit: number;
  windowMs: number;
  subWindowCount?: number;
  maxPenaltyMultiplier?: number;
  maxKeys?: number;
}

export class SlidingWindowBurstSmoother {
  private readonly limit: number;
  private readonly windowMs: number;
  private readonly subWindowCount: number;
  private readonly subWindowMs: number;
  private readonly maxPenaltyMultiplier: number;
  private readonly maxKeys: number;

  private readonly windows = new Map<string, SubWindowBucket[]>();
  private readonly penalties = new Map<string, PenaltyState>();

  constructor(options: SlidingPenaltySmootherOptions) {
    this.limit = Math.max(1, options.limit);
    this.windowMs = Math.max(1000, options.windowMs);
    this.subWindowCount = Math.max(2, options.subWindowCount ?? 6);
    this.subWindowMs = Math.max(1, Math.floor(this.windowMs / this.subWindowCount));
    this.maxPenaltyMultiplier = Math.max(1, options.maxPenaltyMultiplier ?? 8);
    this.maxKeys = Math.max(10, options.maxKeys ?? 10_000);
  }

  private evictIfNeeded(key: string): void {
    if (this.windows.has(key)) {
      const existing = this.windows.get(key)!;
      this.windows.delete(key);
      this.windows.set(key, existing);
      return;
    }
    if (this.windows.size >= this.maxKeys) {
      const oldest = this.windows.keys().next().value;
      if (oldest !== undefined) {
        this.windows.delete(oldest);
        this.penalties.delete(oldest);
      }
    }
  }

  private getOrDecayPenalty(key: string, now: number): PenaltyState {
    const state = this.penalties.get(key);
    if (!state) {
      return { strikes: 0, multiplier: 1, lastViolationAt: 0, lastCleanCheckAt: now };
    }
    const cleanElapsed = now - Math.max(state.lastViolationAt, state.lastCleanCheckAt);
    const cleanWindows = Math.floor(cleanElapsed / this.windowMs);
    if (cleanWindows >= 1 && state.multiplier > 1) {
      const decayedMultiplier = Math.max(
        1,
        Math.floor(state.multiplier / Math.pow(2, cleanWindows)),
      );
      const decayedStrikes = Math.max(0, state.strikes - cleanWindows);
      const updated: PenaltyState = {
        strikes: decayedStrikes,
        multiplier: decayedMultiplier,
        lastViolationAt: state.lastViolationAt,
        lastCleanCheckAt: now,
      };
      this.penalties.set(key, updated);
      return updated;
    }
    return state;
  }

  recordViolation(key: string, now = Date.now()): PenaltyState {
    const current = this.getOrDecayPenalty(key, now);
    const nextStrikes = current.strikes + 1;
    const nextMultiplier = Math.min(
      this.maxPenaltyMultiplier,
      Math.pow(2, Math.max(0, nextStrikes - 1)),
    );
    const updated: PenaltyState = {
      strikes: nextStrikes,
      multiplier: nextMultiplier,
      lastViolationAt: now,
      lastCleanCheckAt: now,
    };
    this.penalties.set(key, updated);
    return updated;
  }

  getPenaltyMultiplier(key: string, now = Date.now()): number {
    return this.getOrDecayPenalty(key, now).multiplier;
  }

  consume(key: string, cost = 1, now = Date.now()): SmootherDecision {
    this.evictIfNeeded(key);
    const currentSlot = Math.floor(now / this.subWindowMs);
    const minValidSlot = currentSlot - (this.subWindowCount - 1);

    const rawBuckets = this.windows.get(key) ?? [];
    const activeBuckets = rawBuckets.filter((b) => b.slot >= minValidSlot);

    // Weighted sliding count: older sub-windows still inside the horizon contribute full count,
    // while the oldest boundary slot is weighted by its remaining overlap fraction.
    const slotProgress = (now % this.subWindowMs) / this.subWindowMs;
    let weightedCount = 0;
    for (const bucket of activeBuckets) {
      if (bucket.slot === minValidSlot) {
        weightedCount += bucket.count * (1 - slotProgress);
      } else {
        weightedCount += bucket.count;
      }
    }

    const penalty = this.getOrDecayPenalty(key, now);
    const resetAt = (currentSlot + 1) * this.subWindowMs;

    if (weightedCount + cost > this.limit) {
      const escalated = this.recordViolation(key, now);
      const baseRetrySeconds = Math.max(1, Math.ceil((resetAt - now) / 1000));
      return {
        allowed: false,
        limit: this.limit,
        remaining: 0,
        weightedCount,
        penaltyMultiplier: escalated.multiplier,
        retryAfterSeconds: baseRetrySeconds * escalated.multiplier,
        resetAt,
      };
    }

    const existingCurrent = activeBuckets.find((b) => b.slot === currentSlot);
    if (existingCurrent) {
      existingCurrent.count += cost;
    } else {
      activeBuckets.push({ slot: currentSlot, count: cost });
    }
    this.windows.set(key, activeBuckets);

    const nextWeighted = weightedCount + cost;
    return {
      allowed: true,
      limit: this.limit,
      remaining: Math.max(0, Math.floor(this.limit - nextWeighted)),
      weightedCount: nextWeighted,
      penaltyMultiplier: penalty.multiplier,
      retryAfterSeconds: 0,
      resetAt,
    };
  }

  clear(): void {
    this.windows.clear();
    this.penalties.clear();
  }
}
