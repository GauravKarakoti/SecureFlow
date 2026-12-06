import { totalRiskScore, severityRank } from "@/lib/severity";

export type ScanDiffClassification = "INTRODUCED" | "FIXED" | "PERSISTENT" | "REGRESSED";

export interface DiffableFinding {
  id: string;
  fingerprint: string;
  type: string;
  severity: string;
  fileLocation: string;
  lineStart?: number | null;
  lineEnd?: number | null;
}

export interface ClassifiedDiffFinding {
  classification: ScanDiffClassification;
  finding: DiffableFinding;
}

export interface ScanDiffSummary {
  counts: {
    introduced: number;
    fixed: number;
    persistent: number;
    regressed: number;
  };
  riskDelta: number;
  baseRiskScore: number;
  headRiskScore: number;
  hasRegressions: boolean;
  introduced: DiffableFinding[];
  fixed: DiffableFinding[];
  persistent: DiffableFinding[];
  regressed: DiffableFinding[];
}

function stableKey(f: DiffableFinding): string {
  return f.fingerprint || `${f.fileLocation}::${f.type}::${f.id}`;
}

function sortFindingsDeterministically(list: DiffableFinding[]): DiffableFinding[] {
  return [...list].sort((a, b) => {
    const sevDiff = severityRank(a.severity) - severityRank(b.severity);
    if (sevDiff !== 0) return sevDiff;
    const fpDiff = stableKey(a).localeCompare(stableKey(b));
    if (fpDiff !== 0) return fpDiff;
    return a.id.localeCompare(b.id);
  });
}

export function computeDeterministicScanDiff(
  baseFindings: readonly DiffableFinding[],
  headFindings: readonly DiffableFinding[],
  options?: { previouslyResolvedFingerprints?: readonly string[] },
): ScanDiffSummary {
  const baseByKey = new Map<string, DiffableFinding>();
  for (const f of baseFindings) {
    const k = stableKey(f);
    if (!baseByKey.has(k)) baseByKey.set(k, f);
  }

  const headByKey = new Map<string, DiffableFinding>();
  for (const f of headFindings) {
    const k = stableKey(f);
    if (!headByKey.has(k)) headByKey.set(k, f);
  }

  const resolvedSet = new Set(options?.previouslyResolvedFingerprints ?? []);

  const introduced: DiffableFinding[] = [];
  const fixed: DiffableFinding[] = [];
  const persistent: DiffableFinding[] = [];
  const regressed: DiffableFinding[] = [];

  for (const [k, headF] of headByKey.entries()) {
    if (baseByKey.has(k)) {
      persistent.push(headF);
    } else if (headF.fingerprint && resolvedSet.has(headF.fingerprint)) {
      regressed.push(headF);
    } else {
      introduced.push(headF);
    }
  }

  for (const [k, baseF] of baseByKey.entries()) {
    if (!headByKey.has(k)) {
      fixed.push(baseF);
    }
  }

  const baseRiskScore = Math.round(totalRiskScore(baseFindings));
  const headRiskScore = Math.round(totalRiskScore(headFindings));

  return {
    counts: {
      introduced: introduced.length,
      fixed: fixed.length,
      persistent: persistent.length,
      regressed: regressed.length,
    },
    riskDelta: headRiskScore - baseRiskScore,
    baseRiskScore,
    headRiskScore,
    hasRegressions: regressed.length > 0,
    introduced: sortFindingsDeterministically(introduced),
    fixed: sortFindingsDeterministically(fixed),
    persistent: sortFindingsDeterministically(persistent),
    regressed: sortFindingsDeterministically(regressed),
  };
}
