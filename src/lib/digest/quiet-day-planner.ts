import {
  prioritizeDigestFindings,
  type DigestFindingInput,
  type PrioritizeDigestResult,
} from "./digest-prioritizer";
import {
  evaluateDigestDeliveryWindow,
  type DigestWindowEvaluation,
  type QuietHoursConfig,
} from "./quiet-window-bundler";

export interface DigestBranchFinding extends DigestFindingInput {
  branch?: string | null;
  isNewSinceLastDigest?: boolean;
}

export interface BranchDedupMetadata {
  dedupeKey: string;
  affectedBranches: string[];
  branchCount: number;
  hasNewFindings: boolean;
}

export interface QuietDayDigestPlan {
  shouldSend: boolean;
  skipReason: "ZERO_DELTA_QUIET_DAY" | null;
  netNewCount: number;
  slaBreachedCount: number;
  prioritized: PrioritizeDigestResult;
  branchMetadata: Record<string, BranchDedupMetadata>;
}

function buildFindingCollapseKey(f: DigestBranchFinding): string {
  const fp = f.fingerprint?.trim();
  if (fp) return `${f.repositoryId}\0${fp}`;
  return `${f.repositoryId}\0${f.type.trim().toUpperCase()}\0${f.fileLocation.trim()}`;
}

/**
 * Collapses identical findings across branches, ranks by severity + SLA breach,
 * and suppresses zero-delta quiet-day digests unless critical SLA reminders exist
 * or `includeZeroDelta` is enabled.
 */
export function deduplicateAcrossBranchesAndPlanDigest(
  findings: readonly DigestBranchFinding[],
  options: { maxItems?: number; includeZeroDelta?: boolean } = {},
): QuietDayDigestPlan {
  const collapsedMap = new Map<
    string,
    {
      representative: DigestBranchFinding;
      branches: Set<string>;
      hasNew: boolean;
    }
  >();

  let netNewCount = 0;
  let slaBreachedCount = 0;

  for (const finding of findings) {
    const isNew = finding.isNewSinceLastDigest !== false;
    if (isNew) netNewCount += 1;
    if (finding.slaBreached) slaBreachedCount += 1;

    const key = buildFindingCollapseKey(finding);
    const branch = finding.branch?.trim() || "default";
    const existing = collapsedMap.get(key);
    if (!existing) {
      collapsedMap.set(key, {
        representative: { ...finding },
        branches: new Set([branch]),
        hasNew: isNew,
      });
    } else {
      existing.branches.add(branch);
      if (isNew) existing.hasNew = true;
      if (finding.slaBreached) {
        existing.representative.slaBreached = true;
      }
    }
  }

  const dedupedInputs: DigestFindingInput[] = Array.from(collapsedMap.values()).map(
    (entry) => entry.representative,
  );
  const prioritized = prioritizeDigestFindings(dedupedInputs, {
    maxItems: options.maxItems ?? 10,
  });

  const branchMetadata: Record<string, BranchDedupMetadata> = {};
  for (const item of prioritized.items) {
    const match = Array.from(collapsedMap.values()).find(
      (entry) =>
        entry.representative.repositoryId === item.repositoryId &&
        (entry.representative.fingerprint ?? null) === item.fingerprint &&
        entry.representative.fileLocation === item.fileLocation,
    );
    if (match) {
      branchMetadata[item.dedupeKey] = {
        dedupeKey: item.dedupeKey,
        affectedBranches: Array.from(match.branches).sort(),
        branchCount: match.branches.size,
        hasNewFindings: match.hasNew,
      };
    }
  }

  const shouldSend =
    Boolean(options.includeZeroDelta) || netNewCount > 0 || slaBreachedCount > 0;

  return {
    shouldSend,
    skipReason: shouldSend ? null : "ZERO_DELTA_QUIET_DAY",
    netNewCount,
    slaBreachedCount,
    prioritized,
    branchMetadata,
  };
}

export function planDigestWithTimezoneWindow(
  findings: readonly DigestBranchFinding[],
  options: {
    nowUtcMs: number;
    tzOffsetMinutes: number;
    quietHours: QuietHoursConfig;
    bypassForCritical?: boolean;
    maxItems?: number;
    includeZeroDelta?: boolean;
  },
): QuietDayDigestPlan & { window: DigestWindowEvaluation } {
  const plan = deduplicateAcrossBranchesAndPlanDigest(findings, {
    maxItems: options.maxItems,
    includeZeroDelta: options.includeZeroDelta,
  });
  const hasCritical = plan.prioritized.countsBySeverity.CRITICAL > 0;
  const window = evaluateDigestDeliveryWindow({
    nowUtcMs: options.nowUtcMs,
    tzOffsetMinutes: options.tzOffsetMinutes,
    quietHours: options.quietHours,
    hasCritical,
    bypassForCritical: options.bypassForCritical,
  });
  return { ...plan, window };
}
