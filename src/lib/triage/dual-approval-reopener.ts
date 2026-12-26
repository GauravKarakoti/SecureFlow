export interface TriageTransitionInput {
  findingId: string;
  severity: string;
  requesterId: string;
  approverIds: readonly string[];
  targetStatus: string;
}

export interface DualApprovalPolicy {
  requiredApprovalsForHighRisk?: number;
  highRiskSeverities?: readonly string[];
}

export interface DualApprovalDecision {
  approved: boolean;
  reasonCode: "APPROVED" | "SELF_APPROVAL_FORBIDDEN" | "INSUFFICIENT_APPROVALS";
  distinctValidApprovers: string[];
}

export interface DismissedFindingCandidate {
  id: string;
  status: string;
  expiresAt?: Date | string | null;
}

export interface ReopenExpiredResult<T extends DismissedFindingCandidate> {
  reopened: Array<{ finding: T; previousStatus: string; newStatus: "OPEN" }>;
  stillSuppressed: T[];
}

export function evaluateTriageTransitionWithSoD(
  transition: TriageTransitionInput,
  policy: DualApprovalPolicy = {},
): DualApprovalDecision {
  const highRiskSet = new Set(
    (policy.highRiskSeverities ?? ["CRITICAL", "HIGH"]).map((s) => s.trim().toUpperCase()),
  );
  const sev = transition.severity.trim().toUpperCase();
  const isHighRisk = highRiskSet.has(sev);
  const required = isHighRisk ? Math.max(1, policy.requiredApprovalsForHighRisk ?? 2) : 1;

  const reqId = transition.requesterId.trim();
  const hasSelfApproval = transition.approverIds.some((id) => id.trim() === reqId);
  if (hasSelfApproval) {
    return {
      approved: false,
      reasonCode: "SELF_APPROVAL_FORBIDDEN",
      distinctValidApprovers: [],
    };
  }

  const distinct = Array.from(
    new Set(transition.approverIds.map((id) => id.trim()).filter(Boolean)),
  );
  if (distinct.length < required) {
    return {
      approved: false,
      reasonCode: "INSUFFICIENT_APPROVALS",
      distinctValidApprovers: distinct,
    };
  }

  return {
    approved: true,
    reasonCode: "APPROVED",
    distinctValidApprovers: distinct,
  };
}
