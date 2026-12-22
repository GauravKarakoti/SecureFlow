/**
 * Repository Security Grade Engine (#2144).
 *
 * Computes a deterministic A–F letter grade (or "N/A" when never scanned)
 * for a repository based on open findings weighted by severity and age.
 *
 * Pure and dependency-free so identical inputs always yield identical output.
 */

export type SecurityGrade = "A" | "B" | "C" | "D" | "F" | "N/A";
import {
  analyzeGradeTrendAndRegressions,
  type GradeRegressionAnalysis,
} from "./grade-regression-alerter";

export interface GradeFindingInput {
  severity: string;
  createdAt: Date | string;
}

export interface SecurityGradeInput {
  hasScans: boolean;
  openFindings: GradeFindingInput[];
  /** Explicit reference timestamp for deterministic age calculations. */
  referenceDate?: Date;
}

export interface SeverityPenaltyBreakdown {
  count: number;
  penalty: number;
}

export interface AgeBucketBreakdown {
  under7d: number;
  days7To29: number;
  days30To89: number;
  days90Plus: number;
}

export interface SecurityGradeBreakdown {
  grade: SecurityGrade;
  score: number | null;
  label: string;
  baseScore: number;
  totalDeductions: number;
  openFindingCount: number;
  bySeverity: {
    critical: SeverityPenaltyBreakdown;
    high: SeverityPenaltyBreakdown;
    medium: SeverityPenaltyBreakdown;
    low: SeverityPenaltyBreakdown;
    info: SeverityPenaltyBreakdown;
  };
  byAge: AgeBucketBreakdown;
}

const MS_PER_DAY = 24 * 60 * 60 * 1000;

export const GRADE_BASE_SCORE = 100;

export const SEVERITY_BASE_WEIGHTS = {
  CRITICAL: 25,
  HIGH: 10,
  MEDIUM: 4,
  LOW: 1,
  INFO: 0,
} as const;

export const AGE_MULTIPLIERS = {
  fresh: { maxDaysExclusive: 7, multiplier: 1.0, label: "< 7 days" },
  aging: { maxDaysExclusive: 30, multiplier: 1.25, label: "7–29 days" },
  stale: { maxDaysExclusive: 90, multiplier: 1.5, label: "30–89 days" },
  longLived: { multiplier: 2.0, label: "90+ days" },
} as const;

export const GRADE_THRESHOLDS = [
  { grade: "A" as const, minScore: 90, label: "Low Risk" },
  { grade: "B" as const, minScore: 80, label: "Guarded" },
  { grade: "C" as const, minScore: 70, label: "Moderate Risk" },
  { grade: "D" as const, minScore: 60, label: "High Risk" },
  { grade: "F" as const, minScore: 0, label: "Critical Risk" },
] as const;

export const SECURITY_GRADE_FORMULA_DOCS = {
  title: "Repository Security Grade (A–F)",
  summary:
    "Starts at 100 and deducts points for each open finding weighted by severity and age. Clamped to 0–100 and mapped to A–F. Repositories with no scans show N/A.",
  severityWeights: SEVERITY_BASE_WEIGHTS,
  ageMultipliers: AGE_MULTIPLIERS,
  gradeThresholds: GRADE_THRESHOLDS,
} as const;

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

/**
 * Returns the age multiplier and bucket key for a finding based on its age in days.
 */
export function getAgeMultiplier(ageDays: number): {
  multiplier: number;
  bucket: keyof AgeBucketBreakdown;
} {
  const normalizedDays = Math.max(0, ageDays);
  if (normalizedDays < AGE_MULTIPLIERS.fresh.maxDaysExclusive) {
    return { multiplier: AGE_MULTIPLIERS.fresh.multiplier, bucket: "under7d" };
  }
  if (normalizedDays < AGE_MULTIPLIERS.aging.maxDaysExclusive) {
    return { multiplier: AGE_MULTIPLIERS.aging.multiplier, bucket: "days7To29" };
  }
  if (normalizedDays < AGE_MULTIPLIERS.stale.maxDaysExclusive) {
    return { multiplier: AGE_MULTIPLIERS.stale.multiplier, bucket: "days30To89" };
  }
  return { multiplier: AGE_MULTIPLIERS.longLived.multiplier, bucket: "days90Plus" };
}

/**
 * Returns the base weight for a finding severity (case-insensitive).
 */
export function getSeverityWeight(severity: string): {
  weight: number;
  key: keyof SecurityGradeBreakdown["bySeverity"];
} {
  switch (severity.toUpperCase()) {
    case "CRITICAL":
      return { weight: SEVERITY_BASE_WEIGHTS.CRITICAL, key: "critical" };
    case "HIGH":
      return { weight: SEVERITY_BASE_WEIGHTS.HIGH, key: "high" };
    case "MEDIUM":
      return { weight: SEVERITY_BASE_WEIGHTS.MEDIUM, key: "medium" };
    case "LOW":
      return { weight: SEVERITY_BASE_WEIGHTS.LOW, key: "low" };
    default:
      return { weight: SEVERITY_BASE_WEIGHTS.INFO, key: "info" };
  }
}

/**
 * Maps a numerical 0–100 score (or null when unscanned) to a letter grade and risk label.
 */
export function scoreToSecurityGrade(score: number | null): {
  grade: SecurityGrade;
  label: string;
} {
  if (score === null) {
    return { grade: "N/A", label: "Never Scanned" };
  }
  for (const tier of GRADE_THRESHOLDS) {
    if (score >= tier.minScore) {
      return { grade: tier.grade, label: tier.label };
    }
  }
  return { grade: "F", label: "Critical Risk" };
}

/**
 * Deterministically calculates the A–F security grade and full breakdown
 * for a repository from its open findings weighted by severity and age.
 */
export function calculateSecurityGrade(input: SecurityGradeInput): SecurityGradeBreakdown {
  if (!input.hasScans) {
    return {
      grade: "N/A",
      score: null,
      label: "Never Scanned",
      baseScore: GRADE_BASE_SCORE,
      totalDeductions: 0,
      openFindingCount: 0,
      bySeverity: {
        critical: { count: 0, penalty: 0 },
        high: { count: 0, penalty: 0 },
        medium: { count: 0, penalty: 0 },
        low: { count: 0, penalty: 0 },
        info: { count: 0, penalty: 0 },
      },
      byAge: {
        under7d: 0,
        days7To29: 0,
        days30To89: 0,
        days90Plus: 0,
      },
    };
  }

  const refTime = (input.referenceDate ?? new Date()).getTime();

  const bySeverity: SecurityGradeBreakdown["bySeverity"] = {
    critical: { count: 0, penalty: 0 },
    high: { count: 0, penalty: 0 },
    medium: { count: 0, penalty: 0 },
    low: { count: 0, penalty: 0 },
    info: { count: 0, penalty: 0 },
  };

  const byAge: AgeBucketBreakdown = {
    under7d: 0,
    days7To29: 0,
    days30To89: 0,
    days90Plus: 0,
  };

  let rawDeductions = 0;

  for (const finding of input.openFindings) {
    const createdMs =
      finding.createdAt instanceof Date
        ? finding.createdAt.getTime()
        : new Date(finding.createdAt).getTime();

    const ageDays = Number.isFinite(createdMs)
      ? Math.max(0, Math.floor((refTime - createdMs) / MS_PER_DAY))
      : 0;

    const { weight, key } = getSeverityWeight(finding.severity);
    const { multiplier, bucket } = getAgeMultiplier(ageDays);
    const penalty = round2(weight * multiplier);

    bySeverity[key].count += 1;
    bySeverity[key].penalty = round2(bySeverity[key].penalty + penalty);
    byAge[bucket] += 1;
    rawDeductions += penalty;
  }

  const totalDeductions = round2(rawDeductions);
  const score = Math.max(
    0,
    Math.min(GRADE_BASE_SCORE, Math.round(GRADE_BASE_SCORE - totalDeductions)),
  );
  const { grade, label } = scoreToSecurityGrade(score);

  return {
    grade,
    score,
    label,
    baseScore: GRADE_BASE_SCORE,
    totalDeductions,
    openFindingCount: input.openFindings.length,
    bySeverity,
    byAge,
  };
}

/**
 * Maps weekly numerical scores to letter grades and evaluates posture
 * trajectory and grade-drop regression alerts.
 */
export function evaluateRepositoryGradeTrajectory(
  weeklyPoints: ReadonlyArray<{ weekLabel: string; score: number | null }>,
  options?: { steepDropPoints?: number; minVelocityThreshold?: number },
): GradeRegressionAnalysis {
  const samples = weeklyPoints.map((pt) => ({
    weekLabel: pt.weekLabel,
    score: pt.score,
    grade: scoreToSecurityGrade(pt.score).grade,
  }));
  return analyzeGradeTrendAndRegressions(samples, options);
}
