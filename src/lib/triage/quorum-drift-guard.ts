export type TriageVoterRole = "VIEWER" | "TRIAGER" | "SECURITY_LEAD" | "ADMIN" | "OWNER";
export type TriageVerdictVote = "CONFIRM" | "FALSE_POSITIVE" | "ACCEPTED_RISK";

export interface TriageQuorumVoteInput {
  reviewerId: string;
  role: TriageVoterRole;
  verdict: TriageVerdictVote;
  votedAtMs: number;
}

export type TriageQuorumStatus =
  "RESOLVED" | "CONFLICTING_VERDICTS" | "PENDING_APPSEC_TIEBREAK" | "INSUFFICIENT_QUORUM";

export interface TriageQuorumResolutionResult {
  status: TriageQuorumStatus;
  resolvedVerdict: TriageVerdictVote | "PENDING_APPSEC_TIEBREAK" | "UNRESOLVED";
  allowDismissal: boolean;
  conflictDetected: boolean;
  requiresAppSecTiebreak: boolean;
  effectiveVotesCount: number;
  ignoredViewerVoteCount: number;
  deduplicatedReviewerIds: string[];
  weightsByVerdict: Record<TriageVerdictVote, number>;
  reason: string;
}

export interface TriageDecisionHistoryEntry {
  severity: string;
  outcome: string;
  decisionLatencyMs: number;
  createdAtMs?: number;
}

export interface DismissalDriftAnomalyResult {
  status: "HEALTHY" | "REQUIRE_SECONDARY_SIGN_OFF";
  anomalyDetected: boolean;
  requireSecondarySignOff: boolean;
  totalDecisions: number;
  dismissalCount: number;
  rapidDismissalCount: number;
  criticalHighTotal: number;
  criticalHighDismissed: number;
  criticalHighDismissalRatio: number;
  reasons: string[];
}

const ROLE_WEIGHTS: Record<TriageVoterRole, number> = {
  VIEWER: 0,
  TRIAGER: 1,
  SECURITY_LEAD: 2,
  ADMIN: 3,
  OWNER: 3,
};

const DISMISSAL_OUTCOMES = new Set(["FALSE_POSITIVE", "ACCEPTED_RISK", "DISMISSED", "IGNORED"]);

/**
 * Aggregates multi-reviewer triage verdicts deduplicating per reviewer by latest
 * timestamp, dropping insufficient `VIEWER` votes, and failing safe toward
 * `PENDING_APPSEC_TIEBREAK` when conflicting or tied verdicts exist.
 */
export function resolveTriageVoteQuorum(
  votes: readonly TriageQuorumVoteInput[],
  options: { requiredWeight?: number; severity?: string } = {},
): TriageQuorumResolutionResult {
  const requiredWeight = Math.max(1, Math.floor(options.requiredWeight ?? 2));
  const isCriticalFinding =
    String(options.severity ?? "")
      .trim()
      .toUpperCase() === "CRITICAL";

  const latestByReviewer = new Map<string, TriageQuorumVoteInput>();
  for (const vote of votes) {
    const reviewerId = vote.reviewerId?.trim();
    if (!reviewerId) continue;
    const prev = latestByReviewer.get(reviewerId);
    if (!prev || vote.votedAtMs >= prev.votedAtMs) {
      latestByReviewer.set(reviewerId, { ...vote, reviewerId });
    }
  }

  const weightsByVerdict: Record<TriageVerdictVote, number> = {
    CONFIRM: 0,
    FALSE_POSITIVE: 0,
    ACCEPTED_RISK: 0,
  };
  const reviewerRoleMap = new Map<TriageVerdictVote, Set<TriageVoterRole>>([
    ["CONFIRM", new Set()],
    ["FALSE_POSITIVE", new Set()],
    ["ACCEPTED_RISK", new Set()],
  ]);

  let ignoredViewerVoteCount = 0;
  let effectiveVotesCount = 0;
  const deduplicatedReviewerIds: string[] = [];

  for (const vote of latestByReviewer.values()) {
    deduplicatedReviewerIds.push(vote.reviewerId);
    const weight = ROLE_WEIGHTS[vote.role] ?? 0;
    if (weight <= 0) {
      ignoredViewerVoteCount += 1;
      continue;
    }
    effectiveVotesCount += 1;
    weightsByVerdict[vote.verdict] += weight;
    reviewerRoleMap.get(vote.verdict)?.add(vote.role);
  }

  const confirmWeight = weightsByVerdict.CONFIRM;
  const dismissWeight = weightsByVerdict.FALSE_POSITIVE + weightsByVerdict.ACCEPTED_RISK;
  const hasConfirm = confirmWeight > 0;
  const hasDismiss = dismissWeight > 0;

  if (hasConfirm && hasDismiss) {
    const seniorConflict =
      reviewerRoleMap.get("CONFIRM")?.has("SECURITY_LEAD") ||
      reviewerRoleMap.get("CONFIRM")?.has("ADMIN") ||
      reviewerRoleMap.get("CONFIRM")?.has("OWNER") ||
      reviewerRoleMap.get("FALSE_POSITIVE")?.has("SECURITY_LEAD") ||
      reviewerRoleMap.get("ACCEPTED_RISK")?.has("SECURITY_LEAD");

    if (confirmWeight === dismissWeight || isCriticalFinding || seniorConflict) {
      return {
        status: "PENDING_APPSEC_TIEBREAK",
        resolvedVerdict: "PENDING_APPSEC_TIEBREAK",
        allowDismissal: false,
        conflictDetected: true,
        requiresAppSecTiebreak: true,
        effectiveVotesCount,
        ignoredViewerVoteCount,
        deduplicatedReviewerIds,
        weightsByVerdict,
        reason:
          confirmWeight === dismissWeight
            ? `Equal-weight tie (${confirmWeight} vs ${dismissWeight}) fails safe to PENDING_APPSEC_TIEBREAK.`
            : "Conflicting CONFIRM vs dismissal votes require AppSec tiebreak sign-off.",
      };
    }

    return {
      status: "CONFLICTING_VERDICTS",
      resolvedVerdict: "PENDING_APPSEC_TIEBREAK",
      allowDismissal: false,
      conflictDetected: true,
      requiresAppSecTiebreak: true,
      effectiveVotesCount,
      ignoredViewerVoteCount,
      deduplicatedReviewerIds,
      weightsByVerdict,
      reason: "Opposing reviewer verdicts detected; blocking auto-dismissal pending tiebreak.",
    };
  }

  // Also fail safe on tie between FALSE_POSITIVE vs ACCEPTED_RISK or low weight
  const sortedBuckets = (
    Object.entries(weightsByVerdict) as Array<[TriageVerdictVote, number]>
  ).sort(([, wa], [, wb]) => wb - wa);
  const [topVerdict, topWeight] = sortedBuckets[0]!;

  if (topWeight < requiredWeight) {
    return {
      status: "INSUFFICIENT_QUORUM",
      resolvedVerdict: "UNRESOLVED",
      allowDismissal: false,
      conflictDetected: false,
      requiresAppSecTiebreak: false,
      effectiveVotesCount,
      ignoredViewerVoteCount,
      deduplicatedReviewerIds,
      weightsByVerdict,
      reason: `Highest verdict weight (${topWeight}) is below required quorum (${requiredWeight}).`,
    };
  }

  return {
    status: "RESOLVED",
    resolvedVerdict: topVerdict,
    allowDismissal: topVerdict === "FALSE_POSITIVE" || topVerdict === "ACCEPTED_RISK",
    conflictDetected: false,
    requiresAppSecTiebreak: false,
    effectiveVotesCount,
    ignoredViewerVoteCount,
    deduplicatedReviewerIds,
    weightsByVerdict,
    reason: `Quorum reached for '${topVerdict}' with weight ${topWeight} (>= ${requiredWeight}).`,
  };
}

/**
 * Monitors rolling triage history for rapid sub-threshold rubber-stamp
 * dismissals (`decisionLatencyMs < rapidDismissalThresholdMs`) and critical/high
 * dismissal ratio spikes triggering mandatory secondary sign-off.
 */
export function detectDismissalDriftAnomaly(
  history: readonly TriageDecisionHistoryEntry[],
  options: {
    rapidDismissalThresholdMs?: number;
    criticalSpikeRatio?: number;
    minHighCriticalSampleSize?: number;
  } = {},
): DismissalDriftAnomalyResult {
  const rapidThresholdMs = Math.max(500, options.rapidDismissalThresholdMs ?? 10_000);
  const criticalSpikeRatio = Math.min(1, Math.max(0.1, options.criticalSpikeRatio ?? 0.6));
  const minSample = Math.max(1, options.minHighCriticalSampleSize ?? 3);

  let dismissalCount = 0;
  let rapidDismissalCount = 0;
  let criticalHighTotal = 0;
  let criticalHighDismissed = 0;
  let rapidCriticalDismissal = false;

  for (const entry of history) {
    const outcome = String(entry.outcome ?? "")
      .trim()
      .toUpperCase();
    const severity = String(entry.severity ?? "")
      .trim()
      .toUpperCase();
    const isDismissal = DISMISSAL_OUTCOMES.has(outcome);
    const isCritOrHigh = severity === "CRITICAL" || severity === "HIGH";

    if (isCritOrHigh) {
      criticalHighTotal += 1;
    }

    if (isDismissal) {
      dismissalCount += 1;
      if (Number.isFinite(entry.decisionLatencyMs) && entry.decisionLatencyMs < rapidThresholdMs) {
        rapidDismissalCount += 1;
        if (severity === "CRITICAL") {
          rapidCriticalDismissal = true;
        }
      }
      if (isCritOrHigh) {
        criticalHighDismissed += 1;
      }
    }
  }

  const criticalHighDismissalRatio =
    criticalHighTotal === 0
      ? 0
      : Math.round((criticalHighDismissed / criticalHighTotal) * 10000) / 10000;

  const reasons: string[] = [];
  if (rapidCriticalDismissal || rapidDismissalCount >= 2) {
    reasons.push(
      `Detected ${rapidDismissalCount} rapid rubber-stamp dismissal(s) under ${rapidThresholdMs}ms.`,
    );
  }
  if (criticalHighTotal >= minSample && criticalHighDismissalRatio > criticalSpikeRatio) {
    reasons.push(
      `CRITICAL/HIGH dismissal rate ${(criticalHighDismissalRatio * 100).toFixed(1)}% exceeds anomaly ceiling ${(criticalSpikeRatio * 100).toFixed(1)}%.`,
    );
  }

  const anomalyDetected = reasons.length > 0;
  return {
    status: anomalyDetected ? "REQUIRE_SECONDARY_SIGN_OFF" : "HEALTHY",
    anomalyDetected,
    requireSecondarySignOff: anomalyDetected,
    totalDecisions: history.length,
    dismissalCount,
    rapidDismissalCount,
    criticalHighTotal,
    criticalHighDismissed,
    criticalHighDismissalRatio,
    reasons,
  };
}
