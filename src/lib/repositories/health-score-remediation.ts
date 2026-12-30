import {
  BASE_SCORE,
  calculateHealthScoreBreakdown,
  type HealthScoreBreakdown,
  type HealthScoreInput,
} from "./health-score";

export interface HealthScoreFactorRow {
  id: string;
  label: string;
  deduction: number;
  detail: string;
  severity: "critical" | "high" | "medium" | "low" | "neutral";
}

export interface RemediationActionHint {
  id: string;
  title: string;
  description: string;
  estimatedGainPoints: number;
  priority: "P0" | "P1" | "P2";
  targetHref?: string;
}

export interface HealthScoreCardModel {
  breakdown: HealthScoreBreakdown;
  factors: HealthScoreFactorRow[];
  topRemediations: RemediationActionHint[];
  isInitialized: boolean;
}

/**
 * Builds transparent factor deductions and the top 3 prioritized remediation
 * actions for a repository health-score card.
 */
export function buildHealthScoreCardModel(
  input: HealthScoreInput,
  repositoryId?: string,
): HealthScoreCardModel {
  const breakdown = calculateHealthScoreBreakdown(input);

  if (!input.hasScans || breakdown.score === null) {
    return {
      breakdown,
      factors: [],
      topRemediations: [
        {
          id: "run-initial-scan",
          title: "Run initial security scan",
          description:
            "Open a pull request or trigger a baseline scan to establish this repository's security score.",
          estimatedGainPoints: BASE_SCORE,
          priority: "P0",
          targetHref: repositoryId ? `/dashboard/repositories/${repositoryId}` : undefined,
        },
      ],
      isInitialized: false,
    };
  }

  const factors: HealthScoreFactorRow[] = [
    {
      id: "critical-findings",
      label: "Open Critical Findings",
      deduction: breakdown.criticalPenalty,
      detail: `${input.openFindings.critical} open critical`,
      severity: breakdown.criticalPenalty > 0 ? "critical" : "neutral",
    },
    {
      id: "high-findings",
      label: "Open High Findings",
      deduction: breakdown.highPenalty,
      detail: `${input.openFindings.high} open high`,
      severity: breakdown.highPenalty > 0 ? "high" : "neutral",
    },
    {
      id: "medium-low-findings",
      label: "Medium / Low / Info Findings",
      deduction: breakdown.mediumPenalty + breakdown.lowPenalty + breakdown.infoPenalty,
      detail: `${input.openFindings.medium}M / ${input.openFindings.low}L / ${input.openFindings.info}I`,
      severity:
        breakdown.mediumPenalty + breakdown.lowPenalty + breakdown.infoPenalty > 0
          ? "medium"
          : "neutral",
    },
    {
      id: "blocked-prs",
      label: "Blocked PRs (30d)",
      deduction: breakdown.blockedPrsPenalty,
      detail: `${input.blockedPrsLast30Days} blocked PR(s)`,
      severity: breakdown.blockedPrsPenalty > 0 ? "high" : "neutral",
    },
    {
      id: "resolve-time",
      label: "Median Resolution SLA",
      deduction: breakdown.resolveTimePenalty,
      detail:
        input.medianResolveTimeMs === null
          ? "No resolved findings yet"
          : `${Math.round(input.medianResolveTimeMs / (1000 * 60 * 60))}h median resolve time`,
      severity: breakdown.resolveTimePenalty > 0 ? "low" : "neutral",
    },
  ];

  const candidateActions: RemediationActionHint[] = [];
  const findingsBase = repositoryId ? `/dashboard/findings?repo=${repositoryId}` : undefined;

  if (breakdown.criticalPenalty > 0) {
    candidateActions.push({
      id: "fix-critical",
      title: `Resolve ${input.openFindings.critical} critical finding(s)`,
      description:
        "Eliminate critical vulnerabilities first to recover the steepest score penalty.",
      estimatedGainPoints: breakdown.criticalPenalty,
      priority: "P0",
      targetHref: findingsBase ? `${findingsBase}&severity=CRITICAL` : undefined,
    });
  }

  if (breakdown.highPenalty > 0) {
    candidateActions.push({
      id: "fix-high",
      title: `Triage ${input.openFindings.high} high-severity finding(s)`,
      description: "Patch or verify high-risk findings before merging new feature branches.",
      estimatedGainPoints: breakdown.highPenalty,
      priority: breakdown.criticalPenalty > 0 ? "P1" : "P0",
      targetHref: findingsBase ? `${findingsBase}&severity=HIGH` : undefined,
    });
  }

  if (breakdown.blockedPrsPenalty > 0) {
    candidateActions.push({
      id: "reduce-blocked-prs",
      title: `Clear ${input.blockedPrsLast30Days} policy-blocked PR(s)`,
      description:
        "Enable pre-commit hooks or local scanner checks to catch policy violations early.",
      estimatedGainPoints: breakdown.blockedPrsPenalty,
      priority: "P1",
    });
  }

  if (breakdown.resolveTimePenalty > 0) {
    candidateActions.push({
      id: "improve-sla",
      title: "Tighten median fix SLA under 24h",
      description: "Assign auto-triage owners on security alerts to reduce resolution latency.",
      estimatedGainPoints: breakdown.resolveTimePenalty,
      priority: "P2",
    });
  }

  const minorPenalty = breakdown.mediumPenalty + breakdown.lowPenalty + breakdown.infoPenalty;
  if (minorPenalty > 0) {
    candidateActions.push({
      id: "clean-minor-findings",
      title: "Batch-fix remaining medium/low findings",
      description: "Clean up lower-severity hygiene issues during routine maintenance.",
      estimatedGainPoints: minorPenalty,
      priority: "P2",
      targetHref: findingsBase ? `${findingsBase}&severity=MEDIUM` : undefined,
    });
  }

  candidateActions.sort((a, b) => b.estimatedGainPoints - a.estimatedGainPoints);

  if (candidateActions.length === 0) {
    candidateActions.push({
      id: "maintain-posture",
      title: "Maintain zero-penalty posture",
      description: "Keep branch protection and automated PR scanning enabled on default branches.",
      estimatedGainPoints: 0,
      priority: "P2",
    });
  }

  return {
    breakdown,
    factors,
    topRemediations: candidateActions.slice(0, 3),
    isInitialized: true,
  };
}
