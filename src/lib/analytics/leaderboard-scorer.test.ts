import { describe, expect, it } from "vitest";
import {
  scoreRemediationEvents,
  summarizeLeaderboardStandings,
} from "./leaderboard-scorer";

describe("leaderboard-scorer (#2868)", () => {
  it("weights severity + MTTR speed bonus and blocks reopen/close churn gaming", () => {
    const ranked = scoreRemediationEvents([
      // Alice resolves 1 CRITICAL within 2h -> 100 + 25 = 125
      {
        contributorId: "alice",
        fingerprint: "fp-crit",
        severity: "CRITICAL",
        mttrHours: 2,
        resolvedAtMs: 1000,
      },
      // Bob churns the same LOW finding 3 times -> counted once (5 + 25 = 30)
      {
        contributorId: "bob",
        fingerprint: "fp-churn",
        severity: "LOW",
        mttrHours: 1,
        resolvedAtMs: 1000,
      },
      {
        contributorId: "bob",
        fingerprint: "fp-churn",
        severity: "LOW",
        mttrHours: 1,
        resolvedAtMs: 2000,
      },
      {
        contributorId: "bob",
        fingerprint: "fp-churn",
        severity: "LOW",
        mttrHours: 1,
        resolvedAtMs: 3000,
      },
    ]);

    expect(ranked[0].contributorId).toBe("alice");
    expect(ranked[0].score).toBe(125);
    expect(ranked[1].contributorId).toBe("bob");
    expect(ranked[1].resolvedCount).toBe(1);
    expect(ranked[1].dedupedChurnCount).toBe(2);
    expect(ranked[1].score).toBe(30);
  });

  it("breaks score ties by lower median MTTR and summarizes standings", () => {
    const tied = scoreRemediationEvents([
      {
        contributorId: "slow",
        fingerprint: "f1",
        severity: "HIGH",
        mttrHours: 20,
        resolvedAtMs: 1,
      },
      {
        contributorId: "fast",
        fingerprint: "f2",
        severity: "HIGH",
        mttrHours: 6,
        resolvedAtMs: 1,
      },
    ]);
    expect(tied.map((r) => r.contributorId)).toEqual(["fast", "slow"]);
    expect(summarizeLeaderboardStandings(tied)).toEqual({
      contributorCount: 2,
      topScore: 60,
    });
  });
});
