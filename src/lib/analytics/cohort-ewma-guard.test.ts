import { describe, expect, it } from "vitest";
import {
  classifyStableHotspotTrend,
  computeEwmaRiskVelocity,
  evaluateCohortSurvivorshipBias,
} from "./cohort-ewma-guard";
import { summarizeSmoothedRiskTrend } from "./risk-trend";
import { computeStabilizedDirectoryTrend, validateHotspotCohortDenominator } from "./hotspots";

describe("cohort-ewma-guard (#3392)", () => {
  it("computes EWMA smoothing cleanly and clamps invalid alpha / negative values", () => {
    expect(computeEwmaRiskVelocity([], 0.3).smoothedSeries).toEqual([]);

    const curve = computeEwmaRiskVelocity([10, 0, 0, 10], 0.5);
    expect(curve.smoothedSeries).toEqual([10, 5, 2.5, 6.25]);
    expect(curve.latestEwma).toBe(6.25);
    expect(curve.peakEwma).toBe(10);

    const clamped = computeEwmaRiskVelocity([-5, 10], 9);
    expect(clamped.alpha).toBe(1);
    expect(clamped.smoothedSeries).toEqual([0, 10]);
  });

  it("suppresses sparse low-support hotspot percentage spikes (0 -> 1) cleanly", () => {
    const zeroToOne = classifyStableHotspotTrend(0, 1, { minSupportThreshold: 5 });
    expect(zeroToOne.direction).toBe("flat");
    expect(zeroToOne.lowConfidence).toBe(true);
    expect(zeroToOne.percentage).toBe(0);
    expect(zeroToOne.rawPercentage).toBe(100);

    const realJump = classifyStableHotspotTrend(0, 20, { minSupportThreshold: 5 });
    expect(realJump.direction).toBe("up");
    expect(realJump.lowConfidence).toBe(false);
    expect(realJump.percentage).toBe(100);
  });

  it("detects cohort survivorship bias and wires into risk-trend and hotspots", () => {
    const now = new Date("2026-12-30T12:00:00.000Z");
    const dayMs = 24 * 60 * 60 * 1000;

    // Sparse single recent finding in directory -> suppressed to flat lowConfidence
    const stabilized = computeStabilizedDirectoryTrend([new Date(now.getTime() - 2 * dayMs)], now);
    expect(stabilized.direction).toBe("flat");
    expect(stabilized.lowConfidence).toBe(true);

    const smoothedTrend = summarizeSmoothedRiskTrend(
      {
        endDate: now,
        days: 3,
        findings: [
          { severity: "CRITICAL", createdAt: new Date(now.getTime() - 2 * dayMs) },
          { severity: "HIGH", createdAt: now },
        ],
      },
      0.5,
    );
    expect(smoothedTrend.ewma.smoothedSeries).toEqual([1, 0.5, 0.75]);

    const cohort = validateHotspotCohortDenominator({
      baselineRepos: ["r-matched", "r-churned-highrisk"],
      currentRepos: ["r-matched", "r-new-clean"],
      metricValues: {
        "r-matched": { baseline: 10, current: 12 }, // actually got worse (+2)!
        "r-churned-highrisk": { baseline: 90 }, // dropped out
        "r-new-clean": { current: 0 }, // onboarded clean
      },
    });
    expect(cohort.survivorshipBiasWarning).toBe(true);
    expect(cohort.rawDelta).toBe(-44); // looks like huge improvement superficially
    expect(cohort.matchedDelta).toBe(2); // matched cohort actually regressed!
    expect(evaluateCohortSurvivorshipBias).toBeDefined();
  });
});
