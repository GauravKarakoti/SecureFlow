import type { ScanFinding } from "./scanner";
import { isShadowFinding } from "@/lib/policies/enforcement-mode";

export type QuorumDecision = "PASS" | "REVIEW REQUIRED" | "BLOCKED";

export interface QuorumRuleVote {
  ruleId: string;
  decision: QuorumDecision;
  weight?: number;
  reason?: string;
}

export interface PolicyQuorumOptions {
  blockThreshold?: number;
  reviewThreshold?: number;
  hardBlockCwes?: readonly string[];
  quorumVotes?: readonly QuorumRuleVote[];
  overrideDecision?: QuorumDecision;
  overrideReason?: string;
}

export interface PolicyQuorumDiagnostics {
  decision: QuorumDecision;
  totalWeightedRisk: number;
  blockingCwes: string[];
  triggeredThresholds: string[];
  overrideAuditTrail: string | null;
}

const SEVERITY_WEIGHTS: Record<string, number> = {
  CRITICAL: 40,
  HIGH: 20,
  MEDIUM: 8,
  LOW: 2,
  NONE: 0,
};

const CONFIDENCE_MULTIPLIERS: Record<string, number> = {
  HIGH: 1.0,
  MEDIUM: 0.75,
  LOW: 0.4,
};

const DECISION_PRIORITY: Record<QuorumDecision, number> = {
  BLOCKED: 3,
  "REVIEW REQUIRED": 2,
  PASS: 1,
};

function normalizeCwe(cwe: string | null | undefined): string {
  if (!cwe) return "";
  const match = String(cwe)
    .toUpperCase()
    .match(/CWE-(\d+)/);
  return match ? `CWE-${match[1]}` : "";
}

export function resolveQuorumVotes(votes: readonly QuorumRuleVote[]): QuorumDecision {
  if (votes.length === 0) return "PASS";
  const totals: Record<QuorumDecision, number> = {
    BLOCKED: 0,
    "REVIEW REQUIRED": 0,
    PASS: 0,
  };
  for (const v of votes) {
    const weight = typeof v.weight === "number" && v.weight > 0 ? v.weight : 1;
    totals[v.decision] += weight;
  }
  const ordered: QuorumDecision[] = ["BLOCKED", "REVIEW REQUIRED", "PASS"];
  return ordered.sort((a, b) => {
    if (totals[b] !== totals[a]) return totals[b] - totals[a];
    return DECISION_PRIORITY[b] - DECISION_PRIORITY[a];
  })[0]!;
}

export function evaluatePolicyQuorum(
  findings: readonly ScanFinding[],
  options: PolicyQuorumOptions = {},
): PolicyQuorumDiagnostics {
  const blockThreshold = options.blockThreshold ?? 80;
  const reviewThreshold = options.reviewThreshold ?? 25;
  const hardBlockSet = new Set(
    (options.hardBlockCwes ?? ["CWE-89", "CWE-78", "CWE-798"]).map((c) => normalizeCwe(c)),
  );

  let totalWeightedRisk = 0;
  const blockingCwes = new Set<string>();
  const triggeredThresholds: string[] = [];

  for (const f of findings) {
    if (f.verificationStatus === "UNVERIFIED") continue;
    if (isShadowFinding(f)) continue;
    const sevWeight = SEVERITY_WEIGHTS[String(f.severity || "MEDIUM").toUpperCase()] ?? 8;
    const confMult = CONFIDENCE_MULTIPLIERS[String(f.confidence || "MEDIUM").toUpperCase()] ?? 0.75;
    totalWeightedRisk += sevWeight * confMult;

    const cwe = normalizeCwe(f.cwe);
    if (cwe && hardBlockSet.has(cwe)) {
      blockingCwes.add(cwe);
    }
  }

  totalWeightedRisk = Number(totalWeightedRisk.toFixed(2));

  let decision: QuorumDecision = "PASS";
  if (blockingCwes.size > 0) {
    decision = "BLOCKED";
    triggeredThresholds.push(`hardBlockCwes:${Array.from(blockingCwes).sort().join(",")}`);
  }
  if (totalWeightedRisk >= blockThreshold) {
    decision = "BLOCKED";
    triggeredThresholds.push(`weightedRisk>=${blockThreshold}`);
  } else if (totalWeightedRisk >= reviewThreshold && decision !== "BLOCKED") {
    decision = "REVIEW REQUIRED";
    triggeredThresholds.push(`weightedRisk>=${reviewThreshold}`);
  }

  if (options.quorumVotes && options.quorumVotes.length > 0) {
    const voteDecision = resolveQuorumVotes(options.quorumVotes);
    if (DECISION_PRIORITY[voteDecision] > DECISION_PRIORITY[decision]) {
      decision = voteDecision;
      triggeredThresholds.push(`quorumVote:${voteDecision}`);
    }
  }

  let overrideAuditTrail: string | null = null;
  if (options.overrideDecision) {
    overrideAuditTrail = `Overridden from ${decision} to ${options.overrideDecision}${options.overrideReason ? `: ${options.overrideReason}` : ""}`;
    decision = options.overrideDecision;
  }

  return {
    decision,
    totalWeightedRisk,
    blockingCwes: Array.from(blockingCwes).sort(),
    triggeredThresholds,
    overrideAuditTrail,
  };
}
