import {
  evaluateBaselineDiff,
  type BaselineDiffResult,
  type BaselineFindingLike,
} from "./baseline-diff";
import {
  evaluateBaselinePromotionQuorum,
  type PromotionApproval,
  type PromotionQuorumPolicy,
  type PromotionQuorumResult,
} from "./drift-promotion-guard";

export type BaselinePromotionDecision =
  | "APPROVED"
  | "BLOCKED_DRIFT"
  | "BLOCKED_REGRESSION"
  | "BLOCKED_BRANCH_POLICY";

export interface BaselinePromotionPolicy {
  protectedBranches?: readonly string[];
  maxDriftRatio?: number;
  maxNewCritical?: number;
  maxNewHigh?: number;
  allowInitialBaseline?: boolean;
}

export interface EvaluateBaselinePromotionInput<T extends BaselineFindingLike = BaselineFindingLike> {
  sourceBranch: string;
  targetBranch?: string;
  baselineFindings: T[];
  candidateFindings: T[];
  policy?: BaselinePromotionPolicy;
}

export interface BaselinePromotionEvaluation<T extends BaselineFindingLike = BaselineFindingLike> {
  decision: BaselinePromotionDecision;
  approved: boolean;
  reasons: string[];
  driftRatio: number;
  isInitialBaseline: boolean;
  diff: BaselineDiffResult<T>;
}

const DEFAULT_PROTECTED_BRANCHES = ["main", "master"];

function normalizeBranch(branch: string): string {
  return branch.trim().replace(/^refs\/heads\//, "");
}

/**
 * Evaluates whether a candidate baseline snapshot from `sourceBranch` may be
 * promoted to replace the protected `targetBranch` baseline without exceeding
 * regression or fingerprint-drift budgets.
 */
export function evaluateBaselinePromotion<T extends BaselineFindingLike = BaselineFindingLike>(
  input: EvaluateBaselinePromotionInput<T>,
): BaselinePromotionEvaluation<T> {
  const policy = input.policy ?? {};
  const protectedBranches = (policy.protectedBranches ?? DEFAULT_PROTECTED_BRANCHES).map(
    normalizeBranch,
  );
  const sourceBranch = normalizeBranch(input.sourceBranch);
  const targetBranch = normalizeBranch(input.targetBranch ?? "main");
  const maxDriftRatio = Math.max(0, policy.maxDriftRatio ?? 0.25);
  const maxNewCritical = Math.max(0, policy.maxNewCritical ?? 0);
  const maxNewHigh = Math.max(0, policy.maxNewHigh ?? 0);
  const allowInitialBaseline = policy.allowInitialBaseline ?? true;

  const diff = evaluateBaselineDiff(input.baselineFindings, input.candidateFindings, {
    failOnNewCritical: true,
    failOnSeverityEscalation: true,
    maxNewHigh,
  });

  const isInitialBaseline = input.baselineFindings.length === 0;
  const churnCount = diff.summary.newCount + diff.summary.resolvedCount;
  const driftRatio =
    diff.summary.baselineTotal === 0
      ? 0
      : Number((churnCount / diff.summary.baselineTotal).toFixed(4));

  const reasons: string[] = [];

  if (!protectedBranches.includes(sourceBranch) && sourceBranch !== targetBranch) {
    reasons.push(
      `Branch '${sourceBranch}' is not eligible to promote baseline for protected branch '${targetBranch}'`,
    );
    return {
      decision: "BLOCKED_BRANCH_POLICY",
      approved: false,
      reasons,
      driftRatio,
      isInitialBaseline,
      diff,
    };
  }

  if (isInitialBaseline && !allowInitialBaseline) {
    reasons.push("Initial baseline promotion is disabled by policy");
    return {
      decision: "BLOCKED_BRANCH_POLICY",
      approved: false,
      reasons,
      driftRatio,
      isInitialBaseline,
      diff,
    };
  }

  if (
    diff.summary.newCriticalCount > maxNewCritical ||
    diff.summary.newHighCount > maxNewHigh ||
    diff.summary.escalatedCount > 0
  ) {
    if (diff.summary.newCriticalCount > maxNewCritical) {
      reasons.push(
        `Net-new CRITICAL findings (${diff.summary.newCriticalCount}) exceed limit (${maxNewCritical})`,
      );
    }
    if (diff.summary.newHighCount > maxNewHigh) {
      reasons.push(
        `Net-new HIGH findings (${diff.summary.newHighCount}) exceed limit (${maxNewHigh})`,
      );
    }
    if (diff.summary.escalatedCount > 0) {
      reasons.push(`Severity escalated on ${diff.summary.escalatedCount} existing finding(s)`);
    }
    return {
      decision: "BLOCKED_REGRESSION",
      approved: false,
      reasons,
      driftRatio,
      isInitialBaseline,
      diff,
    };
  }

  if (!isInitialBaseline && driftRatio > maxDriftRatio) {
    reasons.push(
      `Fingerprint drift ratio (${driftRatio}) exceeds threshold (${maxDriftRatio})`,
    );
    return {
      decision: "BLOCKED_DRIFT",
      approved: false,
      reasons,
      driftRatio,
      isInitialBaseline,
      diff,
    };
  }

  reasons.push(
    isInitialBaseline
      ? `Initialized baseline for '${targetBranch}' with ${diff.summary.currentTotal} finding(s)`
      : `Promoted baseline for '${targetBranch}' (driftRatio=${driftRatio})`,
  );

  return {
    decision: "APPROVED",
    approved: true,
    reasons,
    driftRatio,
    isInitialBaseline,
    diff,
  };
}

export interface BaselinePromotionWithQuorumResult<
  T extends BaselineFindingLike = BaselineFindingLike,
> extends BaselinePromotionEvaluation<T> {
  quorum: PromotionQuorumResult;
}

export function evaluateBaselinePromotionWithQuorumCheck<
  T extends BaselineFindingLike & { triaged?: boolean } = BaselineFindingLike & {
    triaged?: boolean;
  },
>(
  input: EvaluateBaselinePromotionInput<T>,
  approvals: readonly PromotionApproval[],
  quorumPolicy: PromotionQuorumPolicy = {},
): BaselinePromotionWithQuorumResult<T> {
  const base = evaluateBaselinePromotion(input);
  const quorum = evaluateBaselinePromotionQuorum(input.candidateFindings, approvals, quorumPolicy);
  return {
    ...base,
    approved: base.approved && quorum.allowed,
    reasons: quorum.allowed ? base.reasons : [...base.reasons, ...quorum.reasons],
    quorum,
  };
}
