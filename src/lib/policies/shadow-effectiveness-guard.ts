export type ShadowBlastVerdict = "SAFE" | "CAUTION" | "BLOCK_ROLLOUT";

export interface ShadowBlastPolicyReportLike {
  totalScans: number;
  baselineBlockRate: number;
  candidateBlockRate: number;
  netBlockRateDelta: number;
  flips: {
    passToBlock: number;
    blockToPass: number;
    warnToBlock: number;
    totalFlips: number;
  };
  topNewlyTriggeredRules: ReadonlyArray<{ ruleId: string; triggerCount: number }>;
}

export interface ShadowBlastThresholds {
  maxNetBlockRateDelta?: number;
  maxPassToBlockRate?: number;
  maxPassToBlockCount?: number;
}

export interface ShadowBlastAssessment {
  verdict: ShadowBlastVerdict;
  blastRadiusScore: number; // 0..100 (higher = wider blast radius)
  passToBlockRate: number;
  reasons: string[];
  topTriggeringRuleId: string | null;
}

/**
 * Evaluates the operational blast radius of promoting a candidate policy pack
 * from shadow mode to enforcement over historical scan snapshots.
 */
export function evaluateShadowBlastRadius(
  report: ShadowBlastPolicyReportLike,
  thresholds: ShadowBlastThresholds = {},
): ShadowBlastAssessment {
  const maxNetBlockRateDelta = thresholds.maxNetBlockRateDelta ?? 0.15;
  const maxPassToBlockRate = thresholds.maxPassToBlockRate ?? 0.2;
  const maxPassToBlockCount = thresholds.maxPassToBlockCount ?? 10;

  if (report.totalScans <= 0) {
    return {
      verdict: "SAFE",
      blastRadiusScore: 0,
      passToBlockRate: 0,
      reasons: ["No historical scans matched; zero simulated blast radius."],
      topTriggeringRuleId: null,
    };
  }

  const passToBlockRate = Number((report.flips.passToBlock / report.totalScans).toFixed(4));
  const warnToBlockRate = Number((report.flips.warnToBlock / report.totalScans).toFixed(4));

  const rawScore =
    Math.max(0, report.netBlockRateDelta) * 140 + passToBlockRate * 120 + warnToBlockRate * 60;
  const blastRadiusScore = Math.min(100, Math.round(rawScore));
  const topTriggeringRuleId = report.topNewlyTriggeredRules[0]?.ruleId ?? null;

  const reasons: string[] = [];
  if (report.netBlockRateDelta > maxNetBlockRateDelta) {
    reasons.push(
      `Net block rate delta (${(report.netBlockRateDelta * 100).toFixed(1)}%) exceeds ceiling (${(maxNetBlockRateDelta * 100).toFixed(1)}%).`,
    );
  }
  if (passToBlockRate > maxPassToBlockRate) {
    reasons.push(
      `PASS->BLOCK regression rate (${(passToBlockRate * 100).toFixed(1)}%) exceeds limit (${(maxPassToBlockRate * 100).toFixed(1)}%).`,
    );
  }
  if (report.flips.passToBlock > maxPassToBlockCount) {
    reasons.push(
      `PASS->BLOCK flip count (${report.flips.passToBlock}) exceeds count ceiling (${maxPassToBlockCount}).`,
    );
  }

  let verdict: ShadowBlastVerdict = "SAFE";
  if (
    reasons.length >= 2 ||
    report.netBlockRateDelta > maxNetBlockRateDelta * 1.5 ||
    passToBlockRate > maxPassToBlockRate * 1.5
  ) {
    verdict = "BLOCK_ROLLOUT";
  } else if (reasons.length === 1 || blastRadiusScore >= 35) {
    verdict = "CAUTION";
    if (reasons.length === 0) {
      reasons.push(
        `Moderate blast radius score (${blastRadiusScore}/100); monitor shadow telemetry before enforcing.`,
      );
    }
  } else {
    reasons.push("Shadow rollout simulation stays within block-rate & PASS->BLOCK budgets.");
  }

  return {
    verdict,
    blastRadiusScore,
    passToBlockRate,
    reasons,
    topTriggeringRuleId,
  };
}

export type PolicyEffectivenessStatus = "noisy" | "inactive" | "healthy";
export type PolicyRolloutRecommendation =
  "PROMOTE_TO_BLOCK" | "KEEP_SHADOW" | "TUNE_NOISY_RULE" | "MONITOR_INACTIVE";

export interface PolicyFpEffectivenessInput {
  totalFindings: number;
  falsePositiveCount: number;
  resolvedCount: number;
  noisyFpThresholdPct?: number;
  minFindingsForNoisy?: number;
  enforcementMode?: string;
}

export interface PolicyFpEffectivenessResult {
  falsePositiveRate: number;
  resolvedRate: number;
  precisionScore: number;
  status: PolicyEffectivenessStatus;
  recommendation: PolicyRolloutRecommendation;
}

/**
 * Scores per-policy precision, false-positive rate, and shadow-to-block rollout readiness.
 */
export function scorePolicyFalsePositiveEffectiveness(
  input: PolicyFpEffectivenessInput,
): PolicyFpEffectivenessResult {
  const total = Math.max(0, Math.floor(input.totalFindings));
  const fp = Math.max(0, Math.min(total, Math.floor(input.falsePositiveCount)));
  const resolved = Math.max(0, Math.min(total, Math.floor(input.resolvedCount)));
  const noisyThreshold = input.noisyFpThresholdPct ?? 50;
  const minFindings = input.minFindingsForNoisy ?? 3;

  const falsePositiveRate = total > 0 ? Math.round((fp / total) * 100) : 0;
  const resolvedRate = total > 0 ? Math.round((resolved / total) * 100) : 0;
  const precisionScore = total > 0 ? Math.max(0, 100 - falsePositiveRate) : 100;

  let status: PolicyEffectivenessStatus = "healthy";
  if (total === 0) {
    status = "inactive";
  } else if (falsePositiveRate >= noisyThreshold && total >= minFindings) {
    status = "noisy";
  }

  let recommendation: PolicyRolloutRecommendation = "KEEP_SHADOW";
  if (status === "inactive") {
    recommendation = "MONITOR_INACTIVE";
  } else if (status === "noisy") {
    recommendation = "TUNE_NOISY_RULE";
  } else if (input.enforcementMode === "SHADOW" && precisionScore >= 85 && total >= 3) {
    recommendation = "PROMOTE_TO_BLOCK";
  } else if (precisionScore >= 80 && input.enforcementMode !== "SHADOW") {
    recommendation = "PROMOTE_TO_BLOCK";
  }

  return {
    falsePositiveRate,
    resolvedRate,
    precisionScore,
    status,
    recommendation,
  };
}
