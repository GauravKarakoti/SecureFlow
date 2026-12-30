import { describe, expect, it } from "vitest";
import {
  buildPrometheusHistogramSeries,
  escapePrometheusLabelValue,
  pruneStaleInstallationGauges,
} from "./openmetrics-histogram-guard";
import { formatPrometheusMetrics, formatScanDurationHistogram } from "./prometheus";
import { pruneLandingQueueDepthSnapshot } from "./landing-stats";

describe("openmetrics-histogram-guard (#3375)", () => {
  it("escapes Prometheus label values to block newline and quote metric injection", () => {
    const evil = 'inst"\n# TYPE evil counter\nevil 999\\x';
    const escaped = escapePrometheusLabelValue(evil);
    expect(escaped).not.toContain("\n");
    expect(escaped).toBe('inst\\"\\n# TYPE evil counter\\nevil 999\\\\x');

    const output = formatPrometheusMetrics({
      prsCount: 10,
      secretsCount: 2,
      reposCount: 3,
      scanAverage: 1.4,
      isLive: true,
      totalScans: 20,
      totalVulnerabilities: 4,
      totalMisconfigs: 1,
      blockedPRs: 1,
      passedPRs: 19,
      queueDepthPerInstallation: {
        [evil]: 5,
      },
    });
    expect(output).toContain(`installation="${escaped}"`);
    expect(output).not.toContain("\n# TYPE evil counter");
  });

  it("emits strictly monotonic cumulative histogram buckets and ignores invalid observations", () => {
    const series = buildPrometheusHistogramSeries({
      metricName: "secureflow_scan_duration_seconds",
      help: "Scan latency histogram",
      bucketsSec: [2.5, 0.5, 1.0, 0.5],
      observationsSec: [0.3, 1.0, 3.2, 0, -2, Number.NaN, Number.POSITIVE_INFINITY],
      labels: { env: "prod" },
    });

    expect(series.ignoredObservations).toBe(4);
    expect(series.count).toBe(3);
    expect(series.sum).toBeCloseTo(4.5, 6);
    expect(series.buckets.map((b) => [b.le, b.cumulativeCount])).toEqual([
      ["0.5", 1],
      ["1", 2],
      ["2.5", 2],
      ["+Inf", 3],
    ]);
    expect(series.expositionText).toContain(
      'secureflow_scan_duration_seconds_bucket{env="prod",le="+Inf"} 3',
    );
    expect(series.expositionText).toContain('secureflow_scan_duration_seconds_count{env="prod"} 3');
  });

  it("rejects non-monotonic buckets in strict mode", () => {
    expect(() =>
      buildPrometheusHistogramSeries({
        metricName: "secureflow_strict",
        help: "Strict check",
        bucketsSec: [1, 0.5],
        observationsSec: [0.2],
        strictBuckets: true,
      }),
    ).toThrow(/strictly ascending/i);
  });

  it("reaps stale installation gauges and aggregates cardinality overflow into __overflow__", () => {
    const nowMs = 1_000_000;
    const pruned = pruneStaleInstallationGauges(
      [
        { installationId: "stale-org", depth: 99, updatedAtMs: nowMs - 120_000 },
        { installationId: "hot-a", depth: 12, updatedAtMs: nowMs - 1_000 },
        { installationId: "hot-b", depth: 7, updatedAtMs: nowMs - 2_000 },
        { installationId: "tail-c", depth: 3, updatedAtMs: nowMs - 3_000 },
        { installationId: "tail-d", depth: 2, updatedAtMs: nowMs - 4_000 },
      ],
      { nowMs, staleTtlMs: 60_000, maxSeries: 2 },
    );

    expect(pruned.droppedStaleCount).toBe(1);
    expect(pruned.overflowedSeriesCount).toBe(2);
    expect(pruned.overflowDepthTotal).toBe(5);
    expect(pruned.queueDepthPerInstallation).toEqual({
      "hot-a": 12,
      "hot-b": 7,
      __overflow__: 5,
    });
  });

  it("wires histogram and queue pruning helpers into prometheus and landing-stats", () => {
    const hist = formatScanDurationHistogram([0.2, 0.8], {
      metricName: "secureflow_api_latency_seconds",
      labels: { tier: "enterprise" },
    });
    expect(hist.count).toBe(2);
    expect(hist.expositionText).toContain("# TYPE secureflow_api_latency_seconds histogram");

    const snapshot = pruneLandingQueueDepthSnapshot(
      { "inst-1": 4, "inst-2": 9, "inst-3": 1 },
      { nowMs: 50_000, staleTtlMs: 60_000, maxSeries: 2 },
    );
    expect(snapshot.queueDepthPerInstallation).toEqual({
      "inst-2": 9,
      "inst-1": 4,
      __overflow__: 1,
    });
  });
});
