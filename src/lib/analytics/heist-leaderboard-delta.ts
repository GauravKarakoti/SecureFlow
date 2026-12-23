export interface LeaderboardStandingEntry {
  userId: string;
  score: number;
  rank: number;
}

export type DeltaBroadcastReason =
  | "DELTA_READY"
  | "NO_DELTA_SUPPRESSED"
  | "COOLDOWN_COALESCED";

export interface LeaderboardDeltaEvaluation {
  shouldBroadcast: boolean;
  reason: DeltaBroadcastReason;
  changedEntries: LeaderboardStandingEntry[];
}

export interface TransmissionTrackerStats {
  hits: number;
  misses: number;
  evictions: number;
  size: number;
  maxEntries: number;
}

/**
 * Coalesces leaderboard updates per tenant, suppressing identical snapshots and
 * throttling bursty score changes within a configurable cooldown window.
 */
export class LeaderboardDeltaCoalescer {
  private readonly snapshots = new Map<
    string,
    { byUser: Map<string, LeaderboardStandingEntry>; lastEmitMs: number }
  >();

  evaluateDelta(
    tenantId: string,
    incoming: readonly LeaderboardStandingEntry[],
    options: { cooldownMs?: number; nowMs?: number } = {},
  ): LeaderboardDeltaEvaluation {
    const nowMs = options.nowMs ?? Date.now();
    const cooldownMs = Math.max(0, options.cooldownMs ?? 5_000);

    const sorted = [...incoming].sort(
      (a, b) => a.rank - b.rank || b.score - a.score || a.userId.localeCompare(b.userId),
    );

    const prev = this.snapshots.get(tenantId);
    const changedEntries: LeaderboardStandingEntry[] = [];

    for (const entry of sorted) {
      const prior = prev?.byUser.get(entry.userId);
      if (!prior || prior.score !== entry.score || prior.rank !== entry.rank) {
        changedEntries.push(entry);
      }
    }

    if (prev && changedEntries.length === 0 && prev.byUser.size === sorted.length) {
      return {
        shouldBroadcast: false,
        reason: "NO_DELTA_SUPPRESSED",
        changedEntries: [],
      };
    }

    if (prev && nowMs - prev.lastEmitMs < cooldownMs) {
      return {
        shouldBroadcast: false,
        reason: "COOLDOWN_COALESCED",
        changedEntries,
      };
    }

    this.snapshots.set(tenantId, {
      byUser: new Map(sorted.map((e) => [e.userId, { ...e }])),
      lastEmitMs: nowMs,
    });

    return {
      shouldBroadcast: true,
      reason: "DELTA_READY",
      changedEntries: changedEntries.length > 0 ? changedEntries : sorted,
    };
  }

  reset(tenantId?: string): void {
    if (tenantId) this.snapshots.delete(tenantId);
    else this.snapshots.clear();
  }
}

export const defaultLeaderboardDeltaCoalescer = new LeaderboardDeltaCoalescer();

/**
 * Bounded FIFO/LRU cache tracker recording hit/miss/eviction telemetry for
 * Heist transmission windows.
 */
export class WindowedTransmissionTracker<V = string> {
  private readonly entries = new Map<string, { value: V; expiresAtMs: number }>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private hits = 0;
  private misses = 0;
  private evictions = 0;

  constructor(options: { maxEntries?: number; ttlMs?: number } = {}) {
    this.maxEntries = Math.max(1, Math.floor(options.maxEntries ?? 100));
    this.ttlMs = Math.max(100, options.ttlMs ?? 60_000);
  }

  get(key: string, nowMs = Date.now()): V | null {
    const rec = this.entries.get(key);
    if (!rec) {
      this.misses += 1;
      return null;
    }
    if (rec.expiresAtMs <= nowMs) {
      this.entries.delete(key);
      this.misses += 1;
      return null;
    }
    this.hits += 1;
    return rec.value;
  }

  set(key: string, value: V, nowMs = Date.now()): void {
    if (!this.entries.has(key) && this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
        this.evictions += 1;
      }
    }
    this.entries.set(key, { value, expiresAtMs: nowMs + this.ttlMs });
  }

  getStats(): TransmissionTrackerStats {
    return {
      hits: this.hits,
      misses: this.misses,
      evictions: this.evictions,
      size: this.entries.size,
      maxEntries: this.maxEntries,
    };
  }
}
