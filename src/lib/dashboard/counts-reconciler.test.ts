import { describe, expect, it } from "vitest";
import { reconcileOverviewFindingCounts } from "./finding-counts";

describe("counts-reconciler", () => {
  it("detects invariant violations, clamps negative counts, and reconciles against authoritative rows", () => {
    const report = reconcileOverviewFindingCounts({
      materialized: {
        open: -2,
        fixed: 1,
        dismissed: 0,
        total: 5,
        bySeverity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      },
      authoritativeRows: [
        { status: "OPEN", severity: "CRITICAL" },
        { status: "OPEN", severity: "HIGH" },
        { status: "RESOLVED", severity: "MEDIUM" },
        { status: "DISMISSED", severity: "LOW" },
      ],
    });

    expect(report.driftDetected).toBe(true);
    expect(report.invariantViolations).toContain("NEGATIVE_OR_NAN_OPEN");
    expect(report.invariantViolations).toContain("STATUS_SUM_MISMATCH");
    expect(report.invariantViolations).toContain("SEVERITY_BUCKET_SUM_MISMATCH");
    expect(report.reconciled).toEqual({
      open: 2,
      fixed: 1,
      dismissed: 1,
      total: 4,
      bySeverity: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0 },
    });
  });

  it("handles zero-finding repositories cleanly with zero false drift alerts", () => {
    const clean = reconcileOverviewFindingCounts({
      materialized: {
        open: 0,
        fixed: 0,
        dismissed: 0,
        total: 0,
        bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      },
      authoritativeRows: [],
    });

    expect(clean.driftDetected).toBe(false);
    expect(clean.invariantViolations).toEqual([]);
  });
});
