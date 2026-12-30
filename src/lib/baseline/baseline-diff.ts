/**
 * Deterministic Baseline Diff & Regression Gate Evaluator (#2226)
 *
 * Compares current scan findings against a saved security baseline snapshot,
 * classifying NEW, PERSISTENT, RESOLVED, and SEVERITY_ESCALATED findings
 * and enforcing configurable zero-regression PR gate policies.
 */

import {
  isolateBaselineRegressions,
  resolveFindingIdentityKey,
  type RegressionIsolationResult,
  type SnapshotFinding,
} from "./regression-isolator";
import {
  evaluateBaselinePromotion,
  type BaselinePromotionEvaluation,
  type BaselinePromotionPolicy,
} from "./promotion-guard";
import {
  classifyBaselineLineDrift,
  type LineDriftResult,
} from "./drift-promotion-guard";
import {
  rebaseStaleBaselineEntries,
  reconcileThreeWayBaselines,
  type FileRenameMapping,
  type RebasedBaselineResult,
  type ThreeWayBaselineMergeResult,
} from "./branch-merge-rebaser";

export {
  isolateBaselineRegressions,
  resolveFindingIdentityKey,
};
export type {
  RegressionIsolationResult,
  SnapshotFinding,
};

export type BaselineSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type BaselineDiffStatus = "NEW" | "PERSISTENT" | "RESOLVED" | "SEVERITY_ESCALATED";

export interface BaselineFindingLike {
  fingerprint?: string | null;
  type: string;
  severity: string;
  fileLocation: string;
  lineStart?: number | null;
  description?: string;
}

export interface ClassifiedBaselineFinding<T extends BaselineFindingLike = BaselineFindingLike> {
  status: BaselineDiffStatus;
  finding: T;
  previousSeverity?: BaselineSeverity;
  currentSeverity?: BaselineSeverity;
}

export interface BaselineGatePolicy {
  failOnNewCritical?: boolean;
  failOnSeverityEscalation?: boolean;
  maxNewHigh?: number;
  maxNetRegression?: number;
  promotionContext?: {
    sourceBranch: string;
    targetBranch?: string;
    policy?: BaselinePromotionPolicy;
  };
}

export type BaselineGateVerdict = "PASS" | "BLOCK";

export interface BaselineDiffResult<T extends BaselineFindingLike = BaselineFindingLike> {
  newFindings: T[];
  persistentFindings: T[];
  resolvedFindings: T[];
  escalatedFindings: Array<{
    finding: T;
    previousSeverity: BaselineSeverity;
    currentSeverity: BaselineSeverity;
  }>;
  netDelta: number;
  verdict: BaselineGateVerdict;
  blockReasons: string[];
  regressionIsolation?: RegressionIsolationResult<T>;
  promotion?: BaselinePromotionEvaluation<T>;
  summary: {
    baselineTotal: number;
    currentTotal: number;
    newCount: number;
    persistentCount: number;
    resolvedCount: number;
    escalatedCount: number;
    newCriticalCount: number;
    newHighCount: number;
  };
}

const SEVERITY_RANK: Record<BaselineSeverity, number> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

function normalizeSev(severity: string): BaselineSeverity {
  const upper = severity.trim().toUpperCase();
  if (
    upper === "CRITICAL" ||
    upper === "HIGH" ||
    upper === "MEDIUM" ||
    upper === "LOW" ||
    upper === "INFO"
  ) {
    return upper;
  }
  return "MEDIUM";
}

function findingIdentityKey(finding: BaselineFindingLike): string {
  if (finding.fingerprint && finding.fingerprint.trim().length > 0) {
    return `fp:${finding.fingerprint.trim()}`;
  }
  const normalizedPath = finding.fileLocation.replace(/\\/g, "/").replace(/^\.\//, "");
  return `loc:${finding.type.trim().toUpperCase()}|${normalizedPath}|${finding.lineStart ?? 0}`;
}

/** One representative per logical identity, ordered independently of input order. */
function canonicalFindings<T extends BaselineFindingLike>(findings: T[]): Map<string, T> {
  const result = new Map<string, T>();
  const metadataKey = (finding: T) =>
    JSON.stringify(Object.entries(finding).sort(([a], [b]) => a.localeCompare(b)));
  for (const finding of findings) {
    const key = findingIdentityKey(finding);
    const previous = result.get(key);
    const rank = SEVERITY_RANK[normalizeSev(finding.severity)];
    const previousRank = previous ? SEVERITY_RANK[normalizeSev(previous.severity)] : -1;
    if (
      !previous ||
      rank > previousRank ||
      (rank === previousRank && metadataKey(finding) < metadataKey(previous))
    ) {
      result.set(key, finding);
    }
  }
  return new Map([...result.entries()].sort(([a], [b]) => a.localeCompare(b)));
}

/**
 * Diff current scan findings against baseline findings and evaluate regression gate policy.
 */
export function evaluateBaselineDiff<T extends BaselineFindingLike = BaselineFindingLike>(
  baselineFindings: T[],
  currentFindings: T[],
  policy: BaselineGatePolicy = {},
): BaselineDiffResult<T> {
  const failOnNewCritical = policy.failOnNewCritical ?? true;
  const failOnSeverityEscalation = policy.failOnSeverityEscalation ?? true;
  const maxNewHigh = policy.maxNewHigh ?? 0;

  const baselineMap = canonicalFindings(baselineFindings);
  const currentMap = canonicalFindings(currentFindings);

  const matchedBaselineKeys = new Set<string>();
  const newFindings: T[] = [];
  const persistentFindings: T[] = [];
  const escalatedFindings: Array<{
    finding: T;
    previousSeverity: BaselineSeverity;
    currentSeverity: BaselineSeverity;
  }> = [];

  for (const current of currentMap.values()) {
    const key = findingIdentityKey(current);
    const prev = baselineMap.get(key);
    if (!prev) {
      newFindings.push(current);
      continue;
    }

    matchedBaselineKeys.add(key);
    const prevSev = normalizeSev(prev.severity);
    const currSev = normalizeSev(current.severity);

    if (SEVERITY_RANK[currSev] > SEVERITY_RANK[prevSev]) {
      escalatedFindings.push({
        finding: current,
        previousSeverity: prevSev,
        currentSeverity: currSev,
      });
    } else {
      persistentFindings.push(current);
    }
  }

  const resolvedFindings: T[] = [];
  for (const [key, item] of baselineMap.entries()) {
    if (!matchedBaselineKeys.has(key)) {
      resolvedFindings.push(item);
    }
  }

  const newCriticalCount = newFindings.filter(
    (f) => normalizeSev(f.severity) === "CRITICAL",
  ).length;
  const newHighCount = newFindings.filter((f) => normalizeSev(f.severity) === "HIGH").length;
  const netDelta = currentMap.size - baselineMap.size;

  const blockReasons: string[] = [];
  if (failOnNewCritical && newCriticalCount > 0) {
    blockReasons.push(
      `Detected ${newCriticalCount} new CRITICAL finding(s) not present in baseline`,
    );
  }
  if (newHighCount > maxNewHigh) {
    blockReasons.push(
      `New HIGH findings (${newHighCount}) exceed allowed threshold (${maxNewHigh})`,
    );
  }
  if (failOnSeverityEscalation && escalatedFindings.length > 0) {
    blockReasons.push(
      `Detected ${escalatedFindings.length} finding(s) whose severity escalated compared to baseline`,
    );
  }
  if (typeof policy.maxNetRegression === "number" && netDelta > policy.maxNetRegression) {
    blockReasons.push(
      `Net finding regression (${netDelta}) exceeds maxNetRegression (${policy.maxNetRegression})`,
    );
  }

  const regressionIsolation = isolateBaselineRegressions(
    Array.from(currentMap.values()),
    Array.from(baselineMap.values()),
  );

  const promotion = policy.promotionContext
    ? evaluateBaselinePromotion({
        sourceBranch: policy.promotionContext.sourceBranch,
        targetBranch: policy.promotionContext.targetBranch,
        baselineFindings,
        candidateFindings: currentFindings,
        policy: policy.promotionContext.policy,
      })
    : undefined;

  return {
    newFindings,
    persistentFindings,
    resolvedFindings,
    escalatedFindings,
    netDelta,
    verdict: blockReasons.length > 0 ? "BLOCK" : "PASS",
    blockReasons,
    regressionIsolation,
    ...(promotion ? { promotion } : {}),
    summary: {
      // Totals describe logical findings after duplicate reconciliation.
      baselineTotal: baselineMap.size,
      currentTotal: currentMap.size,
      newCount: newFindings.length,
      persistentCount: persistentFindings.length,
      resolvedCount: resolvedFindings.length,
      escalatedCount: escalatedFindings.length,
      newCriticalCount,
      newHighCount,
    },
  };
}

export interface BaselineDiffWithLineDriftResult<
  T extends BaselineFindingLike = BaselineFindingLike,
> extends BaselineDiffResult<T> {
  lineDrift: LineDriftResult<T>;
}

export function evaluateBaselineDiffWithLineDrift<
  T extends BaselineFindingLike = BaselineFindingLike,
>(
  baselineFindings: T[],
  currentFindings: T[],
  policy: BaselineGatePolicy = {},
): BaselineDiffWithLineDriftResult<T> {
  const baseDiff = evaluateBaselineDiff(baselineFindings, currentFindings, policy);
  const lineDrift = classifyBaselineLineDrift(baselineFindings, currentFindings);
  return {
    ...baseDiff,
    lineDrift,
  };
}

export interface BaselineDiffWithRebaseResult<
  T extends BaselineFindingLike = BaselineFindingLike,
> extends BaselineDiffResult<T> {
  rebased: RebasedBaselineResult<T>;
}

/**
 * Re-anchors stale/renamed baseline entries against current scan locations before
 * evaluating the PR regression gate.
 */
export function evaluateBaselineDiffWithRebase<
  T extends BaselineFindingLike = BaselineFindingLike,
>(
  baselineFindings: T[],
  currentFindings: T[],
  policy: BaselineGatePolicy & {
    renameMap?: FileRenameMapping;
    maxLineShiftDelta?: number;
  } = {},
): BaselineDiffWithRebaseResult<T> {
  const rebased = rebaseStaleBaselineEntries(baselineFindings, currentFindings, {
    renameMap: policy.renameMap,
    maxLineShiftDelta: policy.maxLineShiftDelta,
  });
  const baseDiff = evaluateBaselineDiff(rebased.remappedBaseline, currentFindings, policy);
  return {
    ...baseDiff,
    rebased,
  };
}

/**
 * Reconciles three diverged branch baseline snapshots (`ancestor`, `ours`, `theirs`)
 * while detecting severity escalations against prior resolutions.
 */
export function mergeBranchBaselines<
  T extends BaselineFindingLike = BaselineFindingLike,
>(input: {
  ancestor?: readonly T[];
  ours: readonly T[];
  theirs: readonly T[];
  renameMap?: FileRenameMapping;
}): ThreeWayBaselineMergeResult<T> {
  return reconcileThreeWayBaselines(input);
}
