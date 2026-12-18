import type {
  FindingSlaAssessment,
  SlaEscalationTier,
  SlaSeverity,
} from "./sla-escalation";

export type EscalationTargetRole =
  | "NONE"
  | "AUTHOR"
  | "TEAM_LEAD"
  | "SECURITY_ONCALL"
  | "VP_SECURITY";

export interface EscalationRouteEntry {
  findingId: string;
  severity: SlaSeverity;
  tier: SlaEscalationTier;
  targetRole: EscalationTargetRole;
  elapsedRatio: number;
  remainingHours: number;
  overdueHours: number;
  imminentBreach: boolean;
}

export interface EscalationRoutingPlan {
  routes: EscalationRouteEntry[];
  imminentBreachCount: number;
  countsByTarget: Record<EscalationTargetRole, number>;
}

/**
 * Deterministic routing matrix mapping SLA tier and finding severity to
 * the appropriate escalation owner role.
 */
export function resolveEscalationTarget(
  tier: SlaEscalationTier,
  severity: SlaSeverity,
): EscalationTargetRole {
  if (tier === "EXEMPT" || tier === "ON_TRACK") {
    return "NONE";
  }
  if (tier === "AT_RISK") {
    return severity === "CRITICAL" || severity === "HIGH" ? "TEAM_LEAD" : "AUTHOR";
  }
  if (tier === "BREACHED") {
    if (severity === "CRITICAL") return "SECURITY_ONCALL";
    if (severity === "HIGH" || severity === "MEDIUM") return "TEAM_LEAD";
    return "AUTHOR";
  }
  // CRITICAL_BREACH
  return severity === "CRITICAL" || severity === "HIGH"
    ? "VP_SECURITY"
    : "SECURITY_ONCALL";
}

/**
 * Builds an auto-escalation routing plan from SLA assessments, highlighting
 * imminent breaches approaching >= warningThresholdRatio (default 0.8).
 */
export function predictAndRouteSlaEscalations(
  assessments: readonly FindingSlaAssessment[],
  options: { warningThresholdRatio?: number } = {},
): EscalationRoutingPlan {
  const warningRatio = Math.min(1, Math.max(0.1, options.warningThresholdRatio ?? 0.8));
  const countsByTarget: Record<EscalationTargetRole, number> = {
    NONE: 0,
    AUTHOR: 0,
    TEAM_LEAD: 0,
    SECURITY_ONCALL: 0,
    VP_SECURITY: 0,
  };

  const routes: EscalationRouteEntry[] = [];
  let imminentBreachCount = 0;

  for (const item of assessments) {
    if (item.tier === "EXEMPT") {
      countsByTarget.NONE += 1;
      continue;
    }

    const imminentBreach = item.tier === "AT_RISK" && item.elapsedRatio >= warningRatio;
    if (imminentBreach) {
      imminentBreachCount += 1;
    }

    const targetRole = resolveEscalationTarget(item.tier, item.severity);
    countsByTarget[targetRole] += 1;

    if (targetRole !== "NONE") {
      routes.push({
        findingId: item.findingId,
        severity: item.severity,
        tier: item.tier,
        targetRole,
        elapsedRatio: item.elapsedRatio,
        remainingHours: item.remainingHours,
        overdueHours: item.overdueHours,
        imminentBreach,
      });
    }
  }

  routes.sort((a, b) => b.elapsedRatio - a.elapsedRatio || a.findingId.localeCompare(b.findingId));

  return {
    routes,
    imminentBreachCount,
    countsByTarget,
  };
}
