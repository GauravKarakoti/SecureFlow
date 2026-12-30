/**
 * Deterministic baseline-snapshot drift & new-regression isolator (#2763).
 */
import {
  buildRenameNormalizedIdentityKey,
  type FileRenameMapping,
} from "./branch-merge-rebaser";

export interface SnapshotFinding {
  fingerprint?: string | null;
  dynamicFingerprint?: string | null;
  type: string;
  severity: string;
  fileLocation: string;
  lineStart?: number | null;
}

export interface RegressionIsolationResult<T extends SnapshotFinding = SnapshotFinding> {
  newRegressions: T[];
  persistingBaseline: T[];
  resolvedFindings: T[];
  netRiskDelta: number;
  gatePassed: boolean;
  blockReason: string | null;
}

const SEVERITY_RISK_WEIGHT: Record<string, number> = {
  CRITICAL: 10,
  HIGH: 6,
  MEDIUM: 3,
  LOW: 1,
  INFO: 0,
};

export function resolveFindingIdentityKey(finding: SnapshotFinding): string {
  const dyn = finding.dynamicFingerprint?.trim();
  if (dyn) return `dyn:${dyn}`;
  const fp = finding.fingerprint?.trim();
  if (fp) return `fp:${fp}`;
  return `loc:${finding.type}:${finding.fileLocation}:${finding.lineStart ?? 0}`;
}

export function isolateBaselineRegressions<T extends SnapshotFinding = SnapshotFinding>(
  currentFindings: readonly T[],
  baselineFindings: readonly T[],
): RegressionIsolationResult<T> {
  const baselineMap = new Map<string, T>();
  for (const item of baselineFindings) {
    baselineMap.set(resolveFindingIdentityKey(item), item);
  }

  const currentKeys = new Set<string>();
  const newRegressions: T[] = [];
  const persistingBaseline: T[] = [];

  for (const item of currentFindings) {
    const key = resolveFindingIdentityKey(item);
    currentKeys.add(key);
    if (baselineMap.has(key)) {
      persistingBaseline.push(item);
    } else {
      newRegressions.push(item);
    }
  }

  const resolvedFindings: T[] = [];
  for (const [key, item] of baselineMap.entries()) {
    if (!currentKeys.has(key)) {
      resolvedFindings.push(item);
    }
  }

  const addedRisk = newRegressions.reduce(
    (sum, f) => sum + (SEVERITY_RISK_WEIGHT[f.severity.toUpperCase()] ?? 1),
    0,
  );
  const removedRisk = resolvedFindings.reduce(
    (sum, f) => sum + (SEVERITY_RISK_WEIGHT[f.severity.toUpperCase()] ?? 1),
    0,
  );
  const netRiskDelta = addedRisk - removedRisk;

  const criticalOrHighNew = newRegressions.filter((f) => {
    const sev = f.severity.toUpperCase();
    return sev === "CRITICAL" || sev === "HIGH";
  });

  const gatePassed = criticalOrHighNew.length === 0;
  const blockReason = gatePassed
    ? null
    : `Detected ${criticalOrHighNew.length} new CRITICAL/HIGH regression(s) beyond baseline.`;

  const sortStable = (arr: T[]) =>
    arr.sort(
      (a, b) =>
        resolveFindingIdentityKey(a).localeCompare(resolveFindingIdentityKey(b)) ||
        a.severity.localeCompare(b.severity) ||
        a.fileLocation.localeCompare(b.fileLocation) ||
        (a.lineStart ?? 0) - (b.lineStart ?? 0),
    );

  sortStable(newRegressions);
  sortStable(persistingBaseline);
  sortStable(resolvedFindings);

  return {
    newRegressions,
    persistingBaseline,
    resolvedFindings,
    netRiskDelta,
    gatePassed,
    blockReason,
  };
}

/**
 * Resolves a canonical baseline identity key normalizing transitive file renames.
 */
export function resolveRenamedFindingIdentityKey(
  finding: SnapshotFinding,
  renameMap?: FileRenameMapping,
): string {
  return buildRenameNormalizedIdentityKey(finding, renameMap);
}

/**
 * Isolates baseline regressions while preserving identity across refactored/renamed paths.
 */
export function isolateBaselineRegressionsWithRenames<
  T extends SnapshotFinding = SnapshotFinding,
>(
  currentFindings: readonly T[],
  baselineFindings: readonly T[],
  renameMap?: FileRenameMapping,
): RegressionIsolationResult<T> {
  const remappedBaseline = baselineFindings.map((item) => {
    const key = resolveRenamedFindingIdentityKey(item, renameMap);
    if (!key.startsWith("loc:")) return item;
    const mappedPath = key.split("|")[1] ?? item.fileLocation;
    return mappedPath === item.fileLocation ? item : { ...item, fileLocation: mappedPath };
  });
  return isolateBaselineRegressions(currentFindings, remappedBaseline);
}
