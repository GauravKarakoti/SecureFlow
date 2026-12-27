import type { SecurityGrade } from "./security-grade";

export interface GradeRegressionAlertPayload {
  alertTriggered: boolean;
  previousGrade: SecurityGrade;
  currentGrade: SecurityGrade;
  gradeDropSteps: number;
  targetOwners: string[];
  severity: "CRITICAL" | "WARNING" | "NONE";
}

const GRADE_RANK: Record<SecurityGrade, number> = {
  A: 5,
  B: 4,
  C: 3,
  D: 2,
  F: 1,
  "N/A": 0,
};

export function evaluateGradeThresholdAndOwners(
  previousGrade: SecurityGrade,
  currentGrade: SecurityGrade,
  matchedOwners: readonly string[],
  minimumAcceptableGrade: SecurityGrade = "C",
): GradeRegressionAlertPayload {
  const prevRank = GRADE_RANK[previousGrade] ?? 0;
  const currRank = GRADE_RANK[currentGrade] ?? 0;
  const minRank = GRADE_RANK[minimumAcceptableGrade] ?? 3;

  const gradeDropSteps = prevRank > 0 && currRank > 0 ? Math.max(0, prevRank - currRank) : 0;
  const belowFloor = currRank > 0 && currRank < minRank;
  const alertTriggered = gradeDropSteps >= 1 || belowFloor;

  let severity: "CRITICAL" | "WARNING" | "NONE" = "NONE";
  if (belowFloor || gradeDropSteps >= 2) {
    severity = "CRITICAL";
  } else if (gradeDropSteps >= 1) {
    severity = "WARNING";
  }

  return {
    alertTriggered,
    previousGrade,
    currentGrade,
    gradeDropSteps,
    targetOwners: Array.from(new Set(matchedOwners.map((o) => o.trim()).filter(Boolean))).sort(),
    severity,
  };
}
