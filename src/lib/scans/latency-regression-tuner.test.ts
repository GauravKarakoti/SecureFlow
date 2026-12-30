import { describe, expect, it } from "vitest";
import {
  computeLatencyPercentiles,
  detectStageLatencyRegression,
  tuneAdaptiveStageBudget,
} from "./latency-regression-tuner";
import { analyzeStageTimingsSuite, isStageTimingWithinBudget } from "./stage-timings";
import { aggregateScanTelemetry } from "./telemetry";

describe("scan-stage p95/p99 latency regression detector & adaptive budget tuner", () => {
  it("computes accurate min, p50, p95, p99, and max percentiles while ignoring invalid values", () => {
    const empty = computeLatencyPercentiles([]);
    expect(empty).toEqual({
      sampleCount: 0,
      minMs: null,
      p50Ms: null,
      p95Ms: null,
      p99Ms: null,
      maxMs: null,
    });

    const stats = computeLatencyPercentiles([100, 200, 300, 400, 500, -10, Number.NaN]);
    expect(stats.sampleCount).toBe(5);
    expect(stats.minMs).toBe(100);
    expect(stats.p50Ms).toBe(300);
    expect(stats.p95Ms).toBe(480);
    expect(stats.p99Ms).toBe(496);
    expect(stats.maxMs).toBe(500);
  });

  it("detects WARN and CRITICAL regressions while respecting minimum sample count and floor", () => {
    const insufficient = detectStageLatencyRegression({
      stage: "llmMs",
      baselineSamplesMs: [1000, 1100],
      currentSamplesMs: [3000, 3500],
      minSampleCount: 5,
    });
    expect(insufficient.severity).toBe("INSUFFICIENT_DATA");

    const ok = detectStageLatencyRegression({
      stage: "diffFetchMs",
      baselineSamplesMs: [100, 110, 120, 130, 140],
      currentSamplesMs: [105, 115, 125, 135, 145],
    });
    expect(ok.severity).toBe("OK");

    const critical = detectStageLatencyRegression({
      stage: "llmMs",
      baselineSamplesMs: [1000, 1050, 1100, 1150, 1200],
      currentSamplesMs: [2000, 2200, 2400, 2600, 2800],
    });
    expect(critical.severity).toBe("CRITICAL");
    expect(critical.p95Ratio).toBeGreaterThanOrEqual(1.5);
  });

  it("tunes adaptive stage budgets with p99 headroom, hard clamps, and step damping", () => {
    const dampedIncrease = tuneAdaptiveStageBudget({
      stage: "llmMs",
      samplesMs: [8000, 9000, 10000, 12000, 20000],
      currentBudgetMs: 10000,
      headroomMultiplier: 1.5,
      maxStepDeltaRatio: 0.4,
    });
    // Uncapped target is ~1.5 * 19680 = 29520, but max step (+40%) caps increase at 14000ms
    expect(dampedIncrease.direction).toBe("increase");
    expect(dampedIncrease.recommendedBudgetMs).toBe(14000);

    const hold = tuneAdaptiveStageBudget({
      stage: "postingMs",
      samplesMs: [100, 120],
      currentBudgetMs: 5000,
      minSamplesForTuning: 5,
    });
    expect(hold.direction).toBe("hold");
    expect(hold.changed).toBe(false);
  });

  it("integrates with stage-timings suite analysis, budget verification, and aggregateScanTelemetry", () => {
    const baselineScans = [
      { stageTimings: { diffFetchMs: 200, llmMs: 1500, postingMs: 150, totalMs: 1850 } },
      { stageTimings: { diffFetchMs: 210, llmMs: 1600, postingMs: 160, totalMs: 1970 } },
      { stageTimings: { diffFetchMs: 220, llmMs: 1550, postingMs: 155, totalMs: 1925 } },
      { stageTimings: { diffFetchMs: 230, llmMs: 1650, postingMs: 165, totalMs: 2045 } },
      { stageTimings: { diffFetchMs: 240, llmMs: 1700, postingMs: 170, totalMs: 2110 } },
    ];
    const regressedScans = [
      {
        gateConfig: {
          stageTimings: { diffFetchMs: 250, llmMs: 3200, postingMs: 180, totalMs: 3630 },
        },
      },
      {
        gateConfig: {
          stageTimings: { diffFetchMs: 260, llmMs: 3400, postingMs: 190, totalMs: 3850 },
        },
      },
      {
        gateConfig: {
          stageTimings: { diffFetchMs: 270, llmMs: 3600, postingMs: 200, totalMs: 4070 },
        },
      },
      {
        gateConfig: {
          stageTimings: { diffFetchMs: 280, llmMs: 3800, postingMs: 210, totalMs: 4290 },
        },
      },
      {
        gateConfig: {
          stageTimings: { diffFetchMs: 290, llmMs: 4000, postingMs: 220, totalMs: 4510 },
        },
      },
    ];

    const suite = analyzeStageTimingsSuite(regressedScans, baselineScans);
    expect(suite.hasRegression).toBe(true);
    expect(suite.regressions.llmMs.severity).toBe("CRITICAL");
    expect(suite.budgets.llmMs.recommendedBudgetMs).toBeLessThan(45_000);

    const budgetCheck = isStageTimingWithinBudget(regressedScans[4], { llmMs: 3500 });
    expect(budgetCheck.withinBudget).toBe(false);
    expect(budgetCheck.exceededStages).toContain("llmMs");

    const agg = aggregateScanTelemetry([
      { durationMs: 1000 },
      { durationMs: 2000 },
      { durationMs: 3000 },
      { durationMs: 4000 },
      { durationMs: 10000 },
    ]);
    expect(agg.p95DurationMs).toBe(8800);
    expect(agg.p99DurationMs).toBe(9760);
  });
});
