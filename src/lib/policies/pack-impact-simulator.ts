import {
  evaluateShadowBlastRadius,
  type ShadowBlastAssessment,
  type ShadowBlastThresholds,
} from "./shadow-effectiveness-guard";

export type PolicyDecision = "PASS" | "WARN" | "BLOCK";

export interface PolicyRuleSpec {
  id: string;
  cwes?: readonly string[];
  minSeverity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  action: PolicyDecision;
  enabled?: boolean;
}

export interface SnapshotFindingRecord {
  id: string;
  severity: string;
  cwe?: string | null;
}

export interface HistoricalScanSnapshot {
  scanId: string;
  prNumber?: number;
  findings: readonly SnapshotFindingRecord[];
}

export interface ScanDecisionFlip {
  scanId: string;
  prNumber?: number;
  baselineDecision: PolicyDecision;
  candidateDecision: PolicyDecision;
  newlyTriggeredRuleIds: string[];
}

export interface RuleTriggerCount {
  ruleId: string;
  triggerCount: number;
}

export interface PolicyPackImpactReport {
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
  topNewlyTriggeredRules: RuleTriggerCount[];
  flippedScans: ScanDecisionFlip[];
}

const SEVERITY_ORDER_WEIGHT: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

const DECISION_WEIGHT: Record<PolicyDecision, number> = {
  PASS: 0,
  WARN: 1,
  BLOCK: 2,
};

function evaluateSnapshotWithRules(
  snapshot: HistoricalScanSnapshot,
  rules: readonly PolicyRuleSpec[],
): { decision: PolicyDecision; triggeredRuleIds: Set<string> } {
  let worstDecision: PolicyDecision = "PASS";
  const triggeredRuleIds = new Set<string>();

  for (const rule of rules) {
    if (rule.enabled === false) continue;
    const minWeight = rule.minSeverity ? (SEVERITY_ORDER_WEIGHT[rule.minSeverity] ?? 0) : 0;
    const cweSet = rule.cwes ? new Set(rule.cwes.map((c) => c.trim().toUpperCase())) : null;

    const matched = snapshot.findings.some((f) => {
      const sevWeight = SEVERITY_ORDER_WEIGHT[f.severity.trim().toUpperCase()] ?? 0;
      if (sevWeight < minWeight) return false;
      if (cweSet && cweSet.size > 0) {
        const findingCwe = (f.cwe ?? "").trim().toUpperCase();
        if (!cweSet.has(findingCwe)) return false;
      }
      return true;
    });

    if (matched) {
      triggeredRuleIds.add(rule.id);
      if (DECISION_WEIGHT[rule.action] > DECISION_WEIGHT[worstDecision]) {
        worstDecision = rule.action;
      }
    }
  }

  return { decision: worstDecision, triggeredRuleIds };
}

/**
 * Dry-run simulates baseline vs. candidate policy packs over historical scan
 * snapshots without persisting side effects, summarizing decision flips and
 * newly triggered rule attribution.
 */
export function simulatePolicyPackImpact(input: {
  baselineRules: readonly PolicyRuleSpec[];
  candidateRules: readonly PolicyRuleSpec[];
  snapshots: readonly HistoricalScanSnapshot[];
}): PolicyPackImpactReport {
  const totalScans = input.snapshots.length;
  if (totalScans === 0) {
    return {
      totalScans: 0,
      baselineBlockRate: 0,
      candidateBlockRate: 0,
      netBlockRateDelta: 0,
      flips: { passToBlock: 0, blockToPass: 0, warnToBlock: 0, totalFlips: 0 },
      topNewlyTriggeredRules: [],
      flippedScans: [],
    };
  }

  let baselineBlocks = 0;
  let candidateBlocks = 0;
  let passToBlock = 0;
  let blockToPass = 0;
  let warnToBlock = 0;
  let totalFlips = 0;

  const newRuleCounts = new Map<string, number>();
  const flippedScans: ScanDecisionFlip[] = [];

  for (const snapshot of input.snapshots) {
    const baseEval = evaluateSnapshotWithRules(snapshot, input.baselineRules);
    const candEval = evaluateSnapshotWithRules(snapshot, input.candidateRules);

    if (baseEval.decision === "BLOCK") baselineBlocks += 1;
    if (candEval.decision === "BLOCK") candidateBlocks += 1;

    const newlyTriggeredRuleIds: string[] = [];
    for (const ruleId of candEval.triggeredRuleIds) {
      if (!baseEval.triggeredRuleIds.has(ruleId)) {
        newlyTriggeredRuleIds.push(ruleId);
        newRuleCounts.set(ruleId, (newRuleCounts.get(ruleId) ?? 0) + 1);
      }
    }

    if (baseEval.decision !== candEval.decision) {
      totalFlips += 1;
      if (baseEval.decision === "PASS" && candEval.decision === "BLOCK") passToBlock += 1;
      else if (baseEval.decision === "BLOCK" && candEval.decision === "PASS") blockToPass += 1;
      else if (baseEval.decision === "WARN" && candEval.decision === "BLOCK") warnToBlock += 1;

      flippedScans.push({
        scanId: snapshot.scanId,
        prNumber: snapshot.prNumber,
        baselineDecision: baseEval.decision,
        candidateDecision: candEval.decision,
        newlyTriggeredRuleIds,
      });
    }
  }

  const baselineBlockRate = Number((baselineBlocks / totalScans).toFixed(4));
  const candidateBlockRate = Number((candidateBlocks / totalScans).toFixed(4));
  const netBlockRateDelta = Number((candidateBlockRate - baselineBlockRate).toFixed(4));

  const topNewlyTriggeredRules: RuleTriggerCount[] = Array.from(newRuleCounts.entries())
    .map(([ruleId, triggerCount]) => ({ ruleId, triggerCount }))
    .sort((a, b) => b.triggerCount - a.triggerCount || a.ruleId.localeCompare(b.ruleId));

  return {
    totalScans,
    baselineBlockRate,
    candidateBlockRate,
    netBlockRateDelta,
    flips: { passToBlock, blockToPass, warnToBlock, totalFlips },
    topNewlyTriggeredRules,
    flippedScans,
  };
}

/**
 * Runs a shadow-mode policy-pack simulation over historical scan snapshots and
 * returns both the flip breakdown and the operational blast-radius verdict.
 */
export function simulateShadowPolicyBlastRadius(
  input: {
    baselineRules: readonly PolicyRuleSpec[];
    candidateRules: readonly PolicyRuleSpec[];
    snapshots: readonly HistoricalScanSnapshot[];
  },
  thresholds?: ShadowBlastThresholds,
): {
  report: PolicyPackImpactReport;
  blastAssessment: ShadowBlastAssessment;
} {
  const report = simulatePolicyPackImpact(input);
  const blastAssessment = evaluateShadowBlastRadius(report, thresholds);
  return { report, blastAssessment };
}
