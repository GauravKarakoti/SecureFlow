/**
 * Deterministic Incident Blast-Radius Classifier & Escalation Recommender (#2324)
 */

import {
  evaluateSlaEscalation,
  type EscalationRoutingDecision,
  type IncidentSlaPolicy,
} from "./escalation-router";

export type BlastRadiusTier = "ISOLATED" | "SERVICE_WIDE" | "CROSS_REPO" | "ORG_CRITICAL";

export type IncidentEscalationLevel = "SEV4" | "SEV3" | "SEV2" | "SEV1";

export interface CorrelatedIncidentFinding {
  repositoryId: string;
  type: string;
  severity: string;
  fileLocation: string;
  isProductionPath?: boolean;
}

export interface BlastRadiusAssessment {
  blastRadius: BlastRadiusTier;
  escalationLevel: IncidentEscalationLevel;
  affectedRepoCount: number;
  criticalCount: number;
  secretExposureCount: number;
  productionPathHits: number;
  recommendedActions: string[];
}

const PROD_PATH_REGEX =
  /(?:^|\/)(?:auth|iam|prod|production|deploy|infra|k8s|terraform|\.github\/workflows)(?:\/|$)/i;
const SECRET_TYPE_REGEX = /SECRET|TOKEN|KEY|CREDENTIAL|PASSWORD/i;

/**
 * Classify incident blast radius and recommend escalation level + containment actions.
 */
export function classifyIncidentBlastRadius(
  findings: readonly CorrelatedIncidentFinding[],
): BlastRadiusAssessment {
  const repos = new Set<string>();
  let criticalCount = 0;
  let highCount = 0;
  let secretExposureCount = 0;
  let productionPathHits = 0;

  for (const f of findings) {
    repos.add(f.repositoryId);
    const sev = f.severity.trim().toUpperCase();
    if (sev === "CRITICAL") criticalCount += 1;
    else if (sev === "HIGH") highCount += 1;

    if (SECRET_TYPE_REGEX.test(f.type)) {
      secretExposureCount += 1;
    }
    if (f.isProductionPath || PROD_PATH_REGEX.test(f.fileLocation)) {
      productionPathHits += 1;
    }
  }

  const affectedRepoCount = repos.size;

  let blastRadius: BlastRadiusTier = "ISOLATED";
  if (affectedRepoCount >= 3 || (affectedRepoCount >= 2 && secretExposureCount > 0)) {
    blastRadius = "ORG_CRITICAL";
  } else if (affectedRepoCount >= 2) {
    blastRadius = "CROSS_REPO";
  } else if (productionPathHits > 0 || secretExposureCount > 0) {
    blastRadius = "SERVICE_WIDE";
  }

  let escalationLevel: IncidentEscalationLevel = "SEV4";
  if (blastRadius === "ORG_CRITICAL" || (secretExposureCount > 0 && productionPathHits > 0)) {
    escalationLevel = "SEV1";
  } else if (blastRadius === "CROSS_REPO" || criticalCount > 0) {
    escalationLevel = "SEV2";
  } else if (blastRadius === "SERVICE_WIDE" || highCount > 0) {
    escalationLevel = "SEV3";
  }

  const recommendedActions: string[] = [];
  if (secretExposureCount > 0) {
    recommendedActions.push("Revoke and rotate exposed credentials immediately.");
  }
  if (productionPathHits > 0) {
    recommendedActions.push("Freeze production deployments and lock affected branch protections.");
  }
  if (affectedRepoCount >= 2) {
    recommendedActions.push(
      "Trigger organization-wide baseline scan across correlated repositories.",
    );
  }
  if (recommendedActions.length === 0) {
    recommendedActions.push("Assign finding to repository code owner for standard triage.");
  }

  return {
    blastRadius,
    escalationLevel,
    affectedRepoCount,
    criticalCount,
    secretExposureCount,
    productionPathHits,
    recommendedActions,
  };
}

export interface BlastRadiusWithRouting extends BlastRadiusAssessment {
  routing: EscalationRoutingDecision;
}

export function assessBlastRadiusWithSlaRouting(
  findings: readonly CorrelatedIncidentFinding[],
  options: {
    openedAtMs: number;
    acknowledged?: boolean;
    nowMs?: number;
    policy?: IncidentSlaPolicy;
  },
): BlastRadiusWithRouting {
  const assessment = classifyIncidentBlastRadius(findings);
  const routing = evaluateSlaEscalation({
    escalationLevel: assessment.escalationLevel,
    openedAtMs: options.openedAtMs,
    acknowledged: options.acknowledged,
    nowMs: options.nowMs,
    policy: options.policy,
  });
  return {
    ...assessment,
    routing,
  };
}
