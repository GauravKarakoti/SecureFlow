import type { BaselineFindingLike } from "./baseline-diff";

export type DriftClassification = "UNCHANGED" | "LINE_SHIFTED" | "NEW_REGRESSION" | "RESOLVED";

export interface LineDriftResult<T extends BaselineFindingLike = BaselineFindingLike> {
  unchanged: T[];
  lineShifted: Array<{ finding: T; previousLine: number | null; currentLine: number | null }>;
  newRegressions: T[];
  resolved: T[];
}

export interface PromotionApproval {
  reviewerId: string;
  approvedAtMs: number;
}

export interface PromotionQuorumPolicy {
  requiredApprovals?: number;
  approvalTtlMs?: number;
  blockUntriagedCritical?: boolean;
  nowMs?: number;
}

export type QuorumBlockReason = "PROMOTION_BLOCKED_CRITICAL" | "QUORUM_NOT_MET";

export interface PromotionQuorumResult {
  allowed: boolean;
  reasons: QuorumBlockReason[];
  validApprovalCount: number;
  untriagedCriticalCount: number;
}

function stableIdentityKey(f: BaselineFindingLike): string {
  const fp = f.fingerprint?.trim();
  if (fp) return `fp:${fp}`;
  return `loc:${f.fileLocation.trim()}::${f.type.trim()}`;
}

export function classifyBaselineLineDrift<T extends BaselineFindingLike = BaselineFindingLike>(
  baselineFindings: readonly T[],
  currentFindings: readonly T[],
): LineDriftResult<T> {
  const baselineByKey = new Map<string, T>();
  for (const item of baselineFindings) {
    baselineByKey.set(stableIdentityKey(item), item);
  }

  const unchanged: T[] = [];
  const lineShifted: Array<{
    finding: T;
    previousLine: number | null;
    currentLine: number | null;
  }> = [];
  const newRegressions: T[] = [];
  const seenKeys = new Set<string>();

  for (const current of currentFindings) {
    const key = stableIdentityKey(current);
    seenKeys.add(key);
    const prev = baselineByKey.get(key);
    if (!prev) {
      newRegressions.push(current);
      continue;
    }

    const prevLine = prev.lineStart ?? null;
    const currLine = current.lineStart ?? null;
    if (prevLine !== currLine && prev.fileLocation === current.fileLocation) {
      lineShifted.push({
        finding: current,
        previousLine: prevLine,
        currentLine: currLine,
      });
    } else {
      unchanged.push(current);
    }
  }

  const resolved: T[] = [];
  for (const [key, base] of baselineByKey) {
    if (!seenKeys.has(key)) {
      resolved.push(base);
    }
  }

  return { unchanged, lineShifted, newRegressions, resolved };
}

export function evaluateBaselinePromotionQuorum(
  currentFindings: readonly (BaselineFindingLike & { triaged?: boolean })[],
  approvals: readonly PromotionApproval[],
  policy: PromotionQuorumPolicy = {},
): PromotionQuorumResult {
  const requiredApprovals = Math.max(1, policy.requiredApprovals ?? 2);
  const approvalTtlMs = Math.max(60_000, policy.approvalTtlMs ?? 24 * 60 * 60 * 1000);
  const blockUntriagedCritical = policy.blockUntriagedCritical ?? true;
  const nowMs = policy.nowMs ?? Date.now();

  const untriagedCriticalCount = currentFindings.filter(
    (f) => f.severity.trim().toUpperCase() === "CRITICAL" && !f.triaged,
  ).length;

  const validReviewers = new Set<string>();
  for (const approval of approvals) {
    if (
      approval.reviewerId.trim() &&
      nowMs - approval.approvedAtMs <= approvalTtlMs &&
      approval.approvedAtMs <= nowMs
    ) {
      validReviewers.add(approval.reviewerId.trim().toLowerCase());
    }
  }

  const reasons: QuorumBlockReason[] = [];
  if (blockUntriagedCritical && untriagedCriticalCount > 0) {
    reasons.push("PROMOTION_BLOCKED_CRITICAL");
  }
  if (validReviewers.size < requiredApprovals) {
    reasons.push("QUORUM_NOT_MET");
  }

  return {
    allowed: reasons.length === 0,
    reasons,
    validApprovalCount: validReviewers.size,
    untriagedCriticalCount,
  };
}
