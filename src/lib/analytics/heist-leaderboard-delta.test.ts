import { describe, expect, it } from "vitest";
import {
  LeaderboardDeltaCoalescer,
} from "./heist-leaderboard-delta";
import { evaluateLeaderboardDelta } from "../leaderboard/broadcaster";
import { createWindowedTransmissionTracker } from "../heist/transmission-cache";

describe("heist-leaderboard-delta", () => {
  it("suppresses unchanged leaderboard snapshots and coalesces bursty updates within cooldownMs", () => {
    const coalescer = new LeaderboardDeltaCoalescer();
    const initial = [
      { userId: "u1", score: 100, rank: 1 },
      { userId: "u2", score: 80, rank: 2 },
    ];

    const first = evaluateLeaderboardDelta("tenant-1", initial, {
      cooldownMs: 5000,
      nowMs: 1000,
      coalescer,
    });
    expect(first.shouldBroadcast).toBe(true);
    expect(first.reason).toBe("DELTA_READY");

    // Identical standings -> suppressed
    const noop = evaluateLeaderboardDelta("tenant-1", initial, {
      cooldownMs: 5000,
      nowMs: 2000,
      coalescer,
    });
    expect(noop.shouldBroadcast).toBe(false);
    expect(noop.reason).toBe("NO_DELTA_SUPPRESSED");

    // Changed standings inside cooldown -> coalesced
    const changed = [
      { userId: "u2", score: 120, rank: 1 },
      { userId: "u1", score: 100, rank: 2 },
    ];
    const throttled = evaluateLeaderboardDelta("tenant-1", changed, {
      cooldownMs: 5000,
      nowMs: 3000,
      coalescer,
    });
    expect(throttled.shouldBroadcast).toBe(false);
    expect(throttled.reason).toBe("COOLDOWN_COALESCED");
    expect(throttled.changedEntries).toHaveLength(2);

    // After cooldown expires -> emitted
    const emitted = evaluateLeaderboardDelta("tenant-1", changed, {
      cooldownMs: 5000,
      nowMs: 7000,
      coalescer,
    });
    expect(emitted.shouldBroadcast).toBe(true);
    expect(emitted.reason).toBe("DELTA_READY");
  });

  it("tracks bounded FIFO evictions, hits, and misses via createWindowedTransmissionTracker", () => {
    const tracker = createWindowedTransmissionTracker<string>({ maxEntries: 2, ttlMs: 10_000 });
    tracker.set("k1", "v1", 1000);
    tracker.set("k2", "v2", 1000);
    expect(tracker.get("k1", 1500)).toBe("v1");
    expect(tracker.get("missing", 1500)).toBeNull();

    // Third key evicts k1
    tracker.set("k3", "v3", 2000);
    expect(tracker.get("k1", 2500)).toBeNull();

    expect(tracker.getStats()).toEqual({
      hits: 1,
      misses: 2,
      evictions: 1,
      size: 2,
      maxEntries: 2,
    });
  });
});
