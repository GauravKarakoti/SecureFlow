import { describe, expect, it } from "vitest";
import { calculateRiskVelocity, computeMttrPercentiles } from "./risk-velocity";
import { computeRepositoryRiskVelocity } from "./health-service";

describe("MTTR Percentile & Risk Burn-Down Velocity Calculator (#2380)", () => {
  const now = new Date("2026-12-02T12:00:00.000Z");
  const hoursAgo = (h: number) => new Date(now.getTime() - h * 3_600_000);

  it("computes p50, p90, and p99 MTTR percentiles accurately", () => {
    const empty = computeMttrPercentiles([]);
    expect(empty).toEqual({ p50: null, p90: null, p99: null, sampleCount: 0 });

    // [100, 200, 300, 400, 1000]
    const stats = computeMttrPercentiles([1000, 200, 100, 400, 300]);
    expect(stats.sampleCount).toBe(5);
    expect(stats.p50).toBe(300);
    expect(stats.p90).toBe(760);
    expect(stats.p99).toBe(976);
  });

  it("classifies IMPROVING vs DEGRADING risk velocity and integrates with health-service", () => {
    // Resolved 1 CRITICAL (15 pts) + 1 HIGH (8 pts) = 23 pts; inflow 1 MEDIUM (3 pts) -> net -20 (IMPROVING)
    const improving = computeRepositoryRiskVelocity(
      [
        { severity: "CRITICAL", createdAt: hoursAgo(40), resolvedAt: hoursAgo(10) },
        { severity: "HIGH", createdAt: hoursAgo(30), resolvedAt: hoursAgo(5) },
        { severity: "MEDIUM", createdAt: hoursAgo(2), resolvedAt: null },
      ],
      { windowDays: 30, now },
    );

    expect(improving.trend).toBe("DEGRADING");
    expect(improving.inflowCount).toBe(3);
    expect(improving.resolvedCount).toBe(2);
    expect(improving.netRiskDelta).toBe(3); // inflow (15+8+3=26) - resolved (15+8=23) = +3
    expect(improving.mttrPercentilesMs.sampleCount).toBe(2);

    // Pre-window old CRITICAL resolved inside window -> net negative (IMPROVING)
    const burnDown = calculateRiskVelocity(
      [
        { severity: "CRITICAL", createdAt: hoursAgo(45 * 24), resolvedAt: hoursAgo(12) },
        { severity: "LOW", createdAt: hoursAgo(4), resolvedAt: null },
      ],
      { windowDays: 30, now },
    );
    expect(burnDown.inflowCount).toBe(1);
    expect(burnDown.resolvedCount).toBe(1);
    expect(burnDown.netRiskDelta).toBe(-14); // 1 - 15
    expect(burnDown.trend).toBe("IMPROVING");
  });
});
