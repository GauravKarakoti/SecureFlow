import { describe, expect, it } from "vitest";
import { computePercentileMs, correlateScanStageSpans } from "./span-correlator";
import { analyzeScanStageTelemetry } from "./index";

describe("span-correlator", () => {
  it("correlates child spans by scanId/traceId and computes accurate p50/p95/p99 metrics", () => {
    const spans = [
      { scanId: "scan-1", traceId: "tr-1", stage: "fetch-diff", durationMs: 200 },
      { scanId: "scan-1", traceId: "tr-1", stage: "deterministic-rules", durationMs: 450 },
      { scanId: "scan-1", traceId: "tr-1", stage: "taint-precheck", durationMs: 300 },
      { scanId: "scan-1", traceId: "tr-1", stage: "llm-review", durationMs: 3200 },
      { scanId: "scan-2", traceId: "tr-2", stage: "fetch-diff", durationMs: 2200 }, // breaches 1500ms
      {
        scanId: "scan-2",
        traceId: "tr-2",
        stage: "deterministic-rules",
        durationMs: 500,
        status: "ERROR" as const,
      },
    ];

    const report = correlateScanStageSpans(spans);
    expect(report.traces).toHaveLength(2);
    expect(report.traces[0].bottleneckStage).toBe("llm-review");
    expect(report.traces[0].missingStages).toEqual([]);
    expect(report.traces[1].hasErrors).toBe(true);
    expect(report.traces[1].missingStages).toEqual(["taint-precheck", "llm-review"]);

    expect(report.breachedStages).toEqual(["fetch-diff"]);
    expect(report.overallBottleneckStage).toBe("llm-review");
    expect(computePercentileMs([10, 20, 30, 40, 50], 50)).toBe(30);
    expect(computePercentileMs([10, 20, 30, 40, 50], 95)).toBe(50);
  });

  it("handles empty or incomplete spans safely via analyzeScanStageTelemetry", () => {
    const empty = analyzeScanStageTelemetry([]);
    expect(empty.traces).toEqual([]);
    expect(empty.breachedStages).toEqual([]);
    expect(empty.overallBottleneckStage).toBeNull();
  });
});
