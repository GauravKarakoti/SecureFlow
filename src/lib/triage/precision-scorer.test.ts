import { describe, expect, it } from "vitest";
import { scoreRulePrecision, wilsonScoreInterval } from "./precision-scorer";

describe("precision-scorer (#2444)", () => {
  it("computes bounded Wilson confidence intervals", () => {
    expect(wilsonScoreInterval(0, 0)).toEqual({ lower: 0, upper: 1 });
    const ci = wilsonScoreInterval(8, 10);
    expect(ci.lower).toBeGreaterThan(0.45);
    expect(ci.upper).toBeLessThanOrEqual(1);
  });

  it("flags NOISY and DRIFTING rules deterministically and ranks lowest precision first", () => {
    const scores = scoreRulePrecision(
      [
        { ruleId: "rule-clean", status: "FIXED" },
        { ruleId: "rule-clean", status: "FIXED" },
        { ruleId: "rule-clean", status: "FIXED" },
        { ruleId: "rule-noisy", status: "FALSE_POSITIVE" },
        { ruleId: "rule-noisy", status: "FALSE_POSITIVE" },
        { ruleId: "rule-noisy", status: "FIXED" },
        { ruleId: "rule-drift", status: "FIXED", timestamp: 1_000 },
        { ruleId: "rule-drift", status: "FIXED", timestamp: 1_200 },
        { ruleId: "rule-drift", status: "FIXED", timestamp: 1_500 },
        { ruleId: "rule-drift", status: "FIXED", timestamp: 1_800 },
        { ruleId: "rule-drift", status: "FALSE_POSITIVE", timestamp: 3_000 },
      ],
      { recentCutoffMs: 2_500, minSampleSize: 3 },
    );

    expect(scores.map((s) => s.ruleId)).toEqual(["rule-noisy", "rule-drift", "rule-clean"]);
    expect(scores[0]).toMatchObject({
      ruleId: "rule-noisy",
      health: "NOISY",
      recommendation: "DISABLE_OR_REFINE",
    });
    expect(scores[1]).toMatchObject({
      ruleId: "rule-drift",
      health: "DRIFTING",
      recommendation: "TIGHTEN_SELECTOR",
      driftDelta: -1,
    });
    expect(scores[2]).toMatchObject({
      ruleId: "rule-clean",
      health: "HEALTHY",
      precision: 1,
    });
  });
});
