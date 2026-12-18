import { describe, expect, it } from "vitest";
import {
  bucketRiskTrendUtc,
  calculatePerSeverityMttrHours,
  summarizeSeverityTrendVelocity,
} from "./risk-trend";

describe("analytics risk-trend (#2792)", () => {
  it("zero-fills sparse UTC date buckets and computes rolling 7-day average", () => {
    const endDate = new Date("2026-12-10T23:59:59.000Z");
    const buckets = bucketRiskTrendUtc({
      endDate,
      days: 4,
      findings: [
        {
          severity: "CRITICAL",
          createdAt: "2026-12-07T02:00:00.000Z",
          resolvedAt: "2026-12-08T14:00:00.000Z",
        },
        {
          severity: "HIGH",
          createdAt: "2026-12-10T10:00:00.000Z",
        },
      ],
    });

    expect(buckets.map((b) => b.date)).toEqual([
      "2026-12-07",
      "2026-12-08",
      "2026-12-09",
      "2026-12-10",
    ]);
    expect(buckets[0].critical).toBe(1);
    expect(buckets[0].netDelta).toBe(1);
    expect(buckets[1].resolved).toBe(1);
    expect(buckets[1].netDelta).toBe(-1);
    expect(buckets[2].opened).toBe(0);
    expect(buckets[3].rolling7dAvgOpened).toBe(0.5);
  });

  it("computes per-severity MTTR in hours excluding unresolved findings", () => {
    const mttr = calculatePerSeverityMttrHours([
      {
        severity: "CRITICAL",
        createdAt: "2026-12-01T00:00:00.000Z",
        resolvedAt: "2026-12-01T12:00:00.000Z", // 12h
      },
      {
        severity: "CRITICAL",
        createdAt: "2026-12-02T00:00:00.000Z",
        resolvedAt: "2026-12-03T00:00:00.000Z", // 24h -> avg 18h
      },
      {
        severity: "HIGH",
        createdAt: "2026-12-01T00:00:00.000Z",
        resolvedAt: null,
      },
    ]);

    expect(mttr.CRITICAL).toBe(18);
    expect(mttr.HIGH).toBeNull();
    expect(summarizeSeverityTrendVelocity([{ critical: 2, high: 2 }, { medium: 4 }])).toEqual({
      totalFindings: 8,
      averageDailyFindings: 4,
    });
  });
});
