import type { SecurityGrade } from "./security-grade";
import { resolveDeduplicatedCodeownersForFiles } from "./codeowners-router";
import {
  evaluateGradeThresholdAndOwners,
  type GradeRegressionAlertPayload,
} from "./ownership-grade-guard";

export type PostureTrajectory = "IMPROVING" | "STABLE" | "DEGRADING" | "INSUFFICIENT_DATA";

export interface WeeklyScoreSample {
  weekLabel: string;
  score: number | null;
  grade: SecurityGrade;
}

export interface GradeRegressionAnalysis {
  trajectory: PostureTrajectory;
  velocityPerWeek: number;
  alertTriggered: boolean;
  gradeDropSteps: number;
  scoreDelta: number;
  previousGrade: SecurityGrade;
  currentGrade: SecurityGrade;
  reasons: string[];
}

const GRADE_RANK: Record<SecurityGrade, number> = {
  A: 5,
  B: 4,
  C: 3,
  D: 2,
  F: 1,
  "N/A": 0,
};

/**
 * Analyzes weekly repository security-grade snapshots to compute score
 * velocity, classify posture trajectory, and trigger alerts on grade drops or
 * steep score regressions while ignoring null/uninitialized weeks.
 */
export function analyzeGradeTrendAndRegressions(
  weeklySamples: readonly WeeklyScoreSample[],
  options: { steepDropPoints?: number; minVelocityThreshold?: number } = {},
): GradeRegressionAnalysis {
  const valid = weeklySamples.filter(
    (s): s is WeeklyScoreSample & { score: number } =>
      typeof s.score === "number" && Number.isFinite(s.score) && s.grade !== "N/A",
  );

  if (valid.length < 2) {
    const only = valid[0];
    return {
      trajectory: "INSUFFICIENT_DATA",
      velocityPerWeek: 0,
      alertTriggered: false,
      gradeDropSteps: 0,
      scoreDelta: 0,
      previousGrade: only?.grade ?? "N/A",
      currentGrade: only?.grade ?? "N/A",
      reasons: [],
    };
  }

  const first = valid[0]!;
  const prev = valid[valid.length - 2]!;
  const curr = valid[valid.length - 1]!;

  const scoreDelta = curr.score - prev.score;
  const totalSpanDelta = curr.score - first.score;
  const velocityPerWeek = Number((totalSpanDelta / (valid.length - 1)).toFixed(2));
  const gradeDropSteps = Math.max(0, GRADE_RANK[prev.grade] - GRADE_RANK[curr.grade]);

  const steepDropPoints = Math.max(1, options.steepDropPoints ?? 10);
  const minVelocity = Math.max(0.5, options.minVelocityThreshold ?? 2);

  const reasons: string[] = [];
  if (gradeDropSteps > 0) {
    reasons.push(
      `Security grade dropped ${gradeDropSteps} tier(s) from ${prev.grade} to ${curr.grade} (${curr.weekLabel})`,
    );
  }
  if (scoreDelta <= -steepDropPoints) {
    reasons.push(
      `Weekly score dropped by ${Math.abs(scoreDelta)} points (${prev.score} -> ${curr.score})`,
    );
  }

  let trajectory: PostureTrajectory = "STABLE";
  if (gradeDropSteps > 0 || velocityPerWeek <= -minVelocity || scoreDelta <= -steepDropPoints) {
    trajectory = "DEGRADING";
  } else if (velocityPerWeek >= minVelocity || curr.score - first.score >= minVelocity) {
    trajectory = "IMPROVING";
  }

  return {
    trajectory,
    velocityPerWeek,
    alertTriggered: reasons.length > 0,
    gradeDropSteps,
    scoreDelta,
    previousGrade: prev.grade,
    currentGrade: curr.grade,
    reasons,
  };
}

export function evaluateGradeRegressionWithOwnerAlert(
  weeklySamples: readonly WeeklyScoreSample[],
  codeownersContent: string,
  changedFiles: readonly string[],
  options: {
    steepDropPoints?: number;
    minVelocityThreshold?: number;
    minimumAcceptableGrade?: SecurityGrade;
  } = {},
): {
  analysis: GradeRegressionAnalysis;
  ownerAlert: GradeRegressionAlertPayload;
} {
  const analysis = analyzeGradeTrendAndRegressions(weeklySamples, options);
  const ownership = resolveDeduplicatedCodeownersForFiles(codeownersContent, changedFiles);
  const ownerAlert = evaluateGradeThresholdAndOwners(
    analysis.previousGrade,
    analysis.currentGrade,
    ownership.uniqueOwners,
    options.minimumAcceptableGrade,
  );
  return { analysis, ownerAlert };
}
