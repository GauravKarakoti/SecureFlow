export interface BranchBaselineFindingLike {
  fingerprint?: string | null;
  dynamicFingerprint?: string | null;
  type: string;
  severity: string;
  fileLocation: string;
  lineStart?: number | null;
  description?: string;
}

export type FileRenameMapping = Readonly<Record<string, string>>;

export interface ThreeWayBaselineConflict<T extends BranchBaselineFindingLike = BranchBaselineFindingLike> {
  key: string;
  reason: "RESOLUTION_VS_ESCALATION" | "SEVERITY_DIVERGENCE";
  ancestorSeverity: string;
  oursStatus: "RESOLVED" | "PRESENT";
  theirsStatus: "RESOLVED" | "PRESENT";
  oursFinding?: T;
  theirsFinding?: T;
}

export interface ThreeWayBaselineMergeResult<T extends BranchBaselineFindingLike = BranchBaselineFindingLike> {
  clean: boolean;
  mergedBaseline: T[];
  conflicts: ThreeWayBaselineConflict<T>[];
  summary: {
    preservedCount: number;
    addedFromOursCount: number;
    addedFromTheirsCount: number;
    resolvedBothCount: number;
    conflictCount: number;
  };
}

export interface RebasedBaselineResult<T extends BranchBaselineFindingLike = BranchBaselineFindingLike> {
  remappedBaseline: T[];
  staleOrphans: T[];
  relocatedCount: number;
}

const SEV_ORDER: Record<string, number> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

function sevRank(severity: string): number {
  return SEV_ORDER[severity.trim().toUpperCase()] ?? 2;
}

/**
 * Normalizes repository file paths to forward-slash relative form without leading `./` or `/`.
 */
export function normalizeBaselineFilePath(rawPath: string): string {
  return rawPath.trim().replace(/\\/g, "/").replace(/^(?:\.\/|\/)+/, "");
}

/**
 * Resolves transitive rename mappings (`old -> mid -> new`), guarding against cycles.
 */
export function resolveMappedFilePath(
  fileLocation: string,
  renameMap?: FileRenameMapping,
): string {
  let current = normalizeBaselineFilePath(fileLocation);
  if (!renameMap) return current;

  const visited = new Set<string>([current]);
  for (let hops = 0; hops < 8; hops++) {
    const nextRaw = renameMap[current];
    if (!nextRaw) break;
    const next = normalizeBaselineFilePath(nextRaw);
    if (!next || visited.has(next)) break;
    visited.add(next);
    current = next;
  }
  return current;
}

/**
 * Builds a canonical identity key taking file renames into account so refactored
 * file paths preserve their identity across baseline comparisons.
 */
export function buildRenameNormalizedIdentityKey(
  finding: BranchBaselineFindingLike,
  renameMap?: FileRenameMapping,
): string {
  const dyn = finding.dynamicFingerprint?.trim();
  if (dyn) return `dyn:${dyn}`;
  const fp = finding.fingerprint?.trim();
  if (fp) return `fp:${fp}`;
  const mappedPath = resolveMappedFilePath(finding.fileLocation, renameMap);
  return `loc:${finding.type.trim().toUpperCase()}|${mappedPath}|${finding.lineStart ?? 0}`;
}

function indexByKey<T extends BranchBaselineFindingLike>(
  items: readonly T[],
  renameMap?: FileRenameMapping,
): Map<string, T> {
  const map = new Map<string, T>();
  for (const item of items) {
    const key = buildRenameNormalizedIdentityKey(item, renameMap);
    const prev = map.get(key);
    if (!prev || sevRank(item.severity) > sevRank(prev.severity)) {
      map.set(key, item);
    }
  }
  return map;
}

/**
 * Performs a deterministic three-way merge between `ancestor`, `ours`, and `theirs`
 * baseline snapshots, detecting conflicts when one branch resolves a finding while
 * the other escalates its severity.
 */
export function reconcileThreeWayBaselines<T extends BranchBaselineFindingLike = BranchBaselineFindingLike>(input: {
  ancestor?: readonly T[];
  ours: readonly T[];
  theirs: readonly T[];
  renameMap?: FileRenameMapping;
}): ThreeWayBaselineMergeResult<T> {
  const ancestorMap = indexByKey(input.ancestor ?? [], input.renameMap);
  const oursMap = indexByKey(input.ours, input.renameMap);
  const theirsMap = indexByKey(input.theirs, input.renameMap);

  const allKeys = Array.from(
    new Set([...ancestorMap.keys(), ...oursMap.keys(), ...theirsMap.keys()]),
  ).sort((a, b) => a.localeCompare(b));

  const mergedBaseline: T[] = [];
  const conflicts: ThreeWayBaselineConflict<T>[] = [];
  let preservedCount = 0;
  let addedFromOursCount = 0;
  let addedFromTheirsCount = 0;
  let resolvedBothCount = 0;

  for (const key of allKeys) {
    const anc = ancestorMap.get(key);
    const our = oursMap.get(key);
    const thr = theirsMap.get(key);

    if (!anc) {
      if (our && thr) {
        if (sevRank(our.severity) !== sevRank(thr.severity)) {
          conflicts.push({
            key,
            reason: "SEVERITY_DIVERGENCE",
            ancestorSeverity: "ABSENT",
            oursStatus: "PRESENT",
            theirsStatus: "PRESENT",
            oursFinding: our,
            theirsFinding: thr,
          });
        }
        mergedBaseline.push(sevRank(our.severity) >= sevRank(thr.severity) ? our : thr);
        preservedCount += 1;
      } else if (our) {
        mergedBaseline.push(our);
        addedFromOursCount += 1;
      } else if (thr) {
        mergedBaseline.push(thr);
        addedFromTheirsCount += 1;
      }
      continue;
    }

    const ancRank = sevRank(anc.severity);
    if (!our && !thr) {
      resolvedBothCount += 1;
      continue;
    }

    if (!our && thr) {
      if (sevRank(thr.severity) > ancRank) {
        conflicts.push({
          key,
          reason: "RESOLUTION_VS_ESCALATION",
          ancestorSeverity: anc.severity,
          oursStatus: "RESOLVED",
          theirsStatus: "PRESENT",
          theirsFinding: thr,
        });
        mergedBaseline.push(thr);
      } else {
        resolvedBothCount += 1;
      }
      continue;
    }

    if (our && !thr) {
      if (sevRank(our.severity) > ancRank) {
        conflicts.push({
          key,
          reason: "RESOLUTION_VS_ESCALATION",
          ancestorSeverity: anc.severity,
          oursStatus: "PRESENT",
          theirsStatus: "RESOLVED",
          oursFinding: our,
        });
        mergedBaseline.push(our);
      } else {
        resolvedBothCount += 1;
      }
      continue;
    }

    if (our && thr) {
      const ourRank = sevRank(our.severity);
      const thrRank = sevRank(thr.severity);
      if (ourRank !== thrRank && ourRank !== ancRank && thrRank !== ancRank) {
        conflicts.push({
          key,
          reason: "SEVERITY_DIVERGENCE",
          ancestorSeverity: anc.severity,
          oursStatus: "PRESENT",
          theirsStatus: "PRESENT",
          oursFinding: our,
          theirsFinding: thr,
        });
      }
      mergedBaseline.push(ourRank >= thrRank ? our : thr);
      preservedCount += 1;
    }
  }

  return {
    clean: conflicts.length === 0,
    mergedBaseline,
    conflicts,
    summary: {
      preservedCount,
      addedFromOursCount,
      addedFromTheirsCount,
      resolvedBothCount,
      conflictCount: conflicts.length,
    },
  };
}

/**
 * Re-anchors stale location-based baseline entries onto renamed files and shifted
 * line ranges within `maxLineShiftDelta`, returning unmatched stale items separately.
 */
export function rebaseStaleBaselineEntries<T extends BranchBaselineFindingLike = BranchBaselineFindingLike>(
  baselineFindings: readonly T[],
  currentFindings: readonly T[],
  options: {
    renameMap?: FileRenameMapping;
    maxLineShiftDelta?: number;
  } = {},
): RebasedBaselineResult<T> {
  const maxShift = Math.max(0, Math.floor(options.maxLineShiftDelta ?? 50));
  const currentByKey = indexByKey(currentFindings);
  const currentByPathAndType = new Map<string, T[]>();

  for (const cur of currentFindings) {
    const groupKey = `${cur.type.trim().toUpperCase()}|${normalizeBaselineFilePath(cur.fileLocation)}`;
    const bucket = currentByPathAndType.get(groupKey);
    if (bucket) bucket.push(cur);
    else currentByPathAndType.set(groupKey, [cur]);
  }

  const usedCurrentIds = new Set<T>();
  const remappedBaseline: T[] = [];
  const staleOrphans: T[] = [];
  let relocatedCount = 0;

  for (const baseItem of baselineFindings) {
    const mappedPath = resolveMappedFilePath(baseItem.fileLocation, options.renameMap);
    const remappedItem: T =
      mappedPath !== normalizeBaselineFilePath(baseItem.fileLocation)
        ? { ...baseItem, fileLocation: mappedPath }
        : baseItem;

    const exactKey = buildRenameNormalizedIdentityKey(remappedItem);
    const exactMatch = currentByKey.get(exactKey);
    if (exactMatch) {
      usedCurrentIds.add(exactMatch);
      if (remappedItem !== baseItem) relocatedCount += 1;
      remappedBaseline.push(remappedItem);
      continue;
    }

    const bucketKey = `${remappedItem.type.trim().toUpperCase()}|${mappedPath}`;
    const candidates = (currentByPathAndType.get(bucketKey) ?? []).filter(
      (c) => !usedCurrentIds.has(c),
    );

    let bestCandidate: T | null = null;
    let bestDelta = Infinity;
    const baseLine = remappedItem.lineStart ?? 0;

    for (const candidate of candidates) {
      const candLine = candidate.lineStart ?? 0;
      const delta = Math.abs(candLine - baseLine);
      if (delta <= maxShift && delta < bestDelta) {
        bestDelta = delta;
        bestCandidate = candidate;
      }
    }

    if (bestCandidate) {
      usedCurrentIds.add(bestCandidate);
      relocatedCount += 1;
      remappedBaseline.push({
        ...remappedItem,
        lineStart: bestCandidate.lineStart,
        ...(bestCandidate.fingerprint ? { fingerprint: bestCandidate.fingerprint } : {}),
      });
    } else {
      remappedBaseline.push(remappedItem);
      staleOrphans.push(remappedItem);
    }
  }

  return {
    remappedBaseline,
    staleOrphans,
    relocatedCount,
  };
}
