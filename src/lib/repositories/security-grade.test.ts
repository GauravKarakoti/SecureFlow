import { describe, it, expect } from "vitest";
import {
  calculateSecurityGrade,
  getAgeMultiplier,
  getSeverityWeight,
  scoreToSecurityGrade,
  GRADE_BASE_SCORE,
  SEVERITY_BASE_WEIGHTS,
  AGE_MULTIPLIERS,
  SECURITY_GRADE_FORMULA_DOCS,
} from "./security-grade";

const REF_DATE = new Date("2026-12-01T12:00:00Z");

function daysAgo(days: number): Date {
  return new Date(REF_DATE.getTime() - days * 24 * 60 * 60 * 1000);
}

describe("security-grade (#2144)", () => {
  it("returns N/A for repositories that have never been scanned", () => {
    const result = calculateSecurityGrade({
      hasScans: false,
      openFindings: [],
      referenceDate: REF_DATE,
    });

    expect(result.grade).toBe("N/A");
    expect(result.score).toBeNull();
    expect(result.label).toBe("Never Scanned");
    expect(result.totalDeductions).toBe(0);
    expect(result.openFindingCount).toBe(0);
  });

  it("returns grade A (100) for a scanned repository with no open findings", () => {
    const result = calculateSecurityGrade({
      hasScans: true,
      openFindings: [],
      referenceDate: REF_DATE,
    });

    expect(result.grade).toBe("A");
    expect(result.score).toBe(100);
    expect(result.label).toBe("Low Risk");
    expect(result.totalDeductions).toBe(0);
  });

  it("weights open findings by severity", () => {
    // 1 fresh CRITICAL (25) + 1 fresh HIGH (10) + 1 fresh MEDIUM (4) + 1 fresh LOW (1) + 1 INFO (0) = 40 deducted -> 60 (D)
    const result = calculateSecurityGrade({
      hasScans: true,
      referenceDate: REF_DATE,
      openFindings: [
        { severity: "CRITICAL", createdAt: daysAgo(1) },
        { severity: "HIGH", createdAt: daysAgo(1) },
        { severity: "MEDIUM", createdAt: daysAgo(1) },
        { severity: "LOW", createdAt: daysAgo(1) },
        { severity: "INFO", createdAt: daysAgo(1) },
      ],
    });

    expect(result.totalDeductions).toBe(40);
    expect(result.score).toBe(60);
    expect(result.grade).toBe("D");
    expect(result.bySeverity.critical).toEqual({ count: 1, penalty: 25 });
    expect(result.bySeverity.high).toEqual({ count: 1, penalty: 10 });
    expect(result.bySeverity.medium).toEqual({ count: 1, penalty: 4 });
    expect(result.bySeverity.low).toEqual({ count: 1, penalty: 1 });
    expect(result.bySeverity.info).toEqual({ count: 1, penalty: 0 });
  });

  it("applies age multipliers across all age buckets", () => {
    expect(getAgeMultiplier(0)).toEqual({ multiplier: 1.0, bucket: "under7d" });
    expect(getAgeMultiplier(6)).toEqual({ multiplier: 1.0, bucket: "under7d" });
    expect(getAgeMultiplier(7)).toEqual({ multiplier: 1.25, bucket: "days7To29" });
    expect(getAgeMultiplier(29)).toEqual({ multiplier: 1.25, bucket: "days7To29" });
    expect(getAgeMultiplier(30)).toEqual({ multiplier: 1.5, bucket: "days30To89" });
    expect(getAgeMultiplier(89)).toEqual({ multiplier: 1.5, bucket: "days30To89" });
    expect(getAgeMultiplier(90)).toEqual({ multiplier: 2.0, bucket: "days90Plus" });
    expect(getAgeMultiplier(365)).toEqual({ multiplier: 2.0, bucket: "days90Plus" });

    // 1 HIGH finding aged 90+ days: 10 * 2.0 = 20 penalty -> score 80 -> Grade B
    const agedHigh = calculateSecurityGrade({
      hasScans: true,
      referenceDate: REF_DATE,
      openFindings: [{ severity: "HIGH", createdAt: daysAgo(95) }],
    });
    expect(agedHigh.totalDeductions).toBe(20);
    expect(agedHigh.score).toBe(80);
    expect(agedHigh.grade).toBe("B");
    expect(agedHigh.byAge.days90Plus).toBe(1);

    // 1 CRITICAL finding aged 90+ days: 25 * 2.0 = 50 penalty -> score 50 -> Grade F
    const agedCritical = calculateSecurityGrade({
      hasScans: true,
      referenceDate: REF_DATE,
      openFindings: [{ severity: "CRITICAL", createdAt: daysAgo(95) }],
    });
    expect(agedCritical.totalDeductions).toBe(50);
    expect(agedCritical.score).toBe(50);
    expect(agedCritical.grade).toBe("F");
  });

  it("maps scores to A-F grade thresholds and clamps score at 0", () => {
    expect(scoreToSecurityGrade(100).grade).toBe("A");
    expect(scoreToSecurityGrade(90).grade).toBe("A");
    expect(scoreToSecurityGrade(89).grade).toBe("B");
    expect(scoreToSecurityGrade(80).grade).toBe("B");
    expect(scoreToSecurityGrade(79).grade).toBe("C");
    expect(scoreToSecurityGrade(70).grade).toBe("C");
    expect(scoreToSecurityGrade(69).grade).toBe("D");
    expect(scoreToSecurityGrade(60).grade).toBe("D");
    expect(scoreToSecurityGrade(59).grade).toBe("F");
    expect(scoreToSecurityGrade(0).grade).toBe("F");
    expect(scoreToSecurityGrade(null).grade).toBe("N/A");

    // 5 CRITICAL findings -> clamped to 0 (F)
    const overloaded = calculateSecurityGrade({
      hasScans: true,
      referenceDate: REF_DATE,
      openFindings: Array.from({ length: 5 }, () => ({
        severity: "CRITICAL",
        createdAt: daysAgo(10),
      })),
    });
    expect(overloaded.score).toBe(0);
    expect(overloaded.grade).toBe("F");
  });

  it("is deterministic: same data always produces the exact same grade regardless of order", () => {
    const findingsA = [
      { severity: "CRITICAL", createdAt: daysAgo(45) },
      { severity: "HIGH", createdAt: daysAgo(12) },
      { severity: "MEDIUM", createdAt: daysAgo(3) },
      { severity: "LOW", createdAt: daysAgo(120) },
    ];
    const findingsB = [...findingsA].reverse();

    const first = calculateSecurityGrade({
      hasScans: true,
      openFindings: findingsA,
      referenceDate: REF_DATE,
    });
    const second = calculateSecurityGrade({
      hasScans: true,
      openFindings: findingsB,
      referenceDate: REF_DATE,
    });
    const third = calculateSecurityGrade({
      hasScans: true,
      openFindings: findingsA,
      referenceDate: REF_DATE,
    });

    expect(first).toEqual(second);
    expect(first).toEqual(third);
  });

  it("handles case-insensitive severities and exports formula documentation constants", () => {
    expect(getSeverityWeight("critical")).toEqual({ weight: 25, key: "critical" });
    expect(getSeverityWeight("unknown")).toEqual({ weight: 0, key: "info" });
    expect(GRADE_BASE_SCORE).toBe(100);
    expect(SEVERITY_BASE_WEIGHTS.CRITICAL).toBe(25);
    expect(AGE_MULTIPLIERS.longLived.multiplier).toBe(2.0);
    expect(SECURITY_GRADE_FORMULA_DOCS.gradeThresholds).toHaveLength(5);
  });
});
