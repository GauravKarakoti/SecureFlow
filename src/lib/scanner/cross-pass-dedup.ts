import { extractCanonicalCwe, normalizeFindingPath } from "./finding-dedup";

export interface CrossPassFindingCandidate {
  fileLocation?: string | null;
  lineNumber?: number | null;
  line?: number | null;
  severity?: string | null;
  confidence?: number | null;
  cweId?: string | null;
  cwe?: string | null;
  ruleId?: string | null;
  source?: string | null;
  pass?: string | null;
  title?: string | null;
  complianceTags?: string[] | null;
  crossPassMeta?: CrossPassMergedMetadata;
}

export interface CrossPassMergedMetadata {
  clusterSize: number;
  mergedSignatures: string[];
  mergedSources: string[];
  equivalenceGroup: string | null;
  minLine: number | null;
  maxLine: number | null;
}

export interface CrossPassDedupOptions {
  /** Maximum line delta (`+-lineWindow`) to consider two findings in the same cluster. Default: 3. */
  lineWindow?: number;
}

export interface CrossPassDedupTelemetry {
  inputCount: number;
  outputCount: number;
  collapsedCount: number;
  clustersMerged: number;
}

export interface CrossPassDedupResult<T extends CrossPassFindingCandidate> {
  findings: T[];
  telemetry: CrossPassDedupTelemetry;
}

const CWE_EQUIVALENCE_FAMILIES: ReadonlyArray<{ group: string; cwes: readonly string[] }> = [
  { group: "CWE-GROUP-SQLI", cwes: ["CWE-89", "CWE-564", "CWE-943"] },
  { group: "CWE-GROUP-XSS", cwes: ["CWE-79", "CWE-80", "CWE-81", "CWE-83", "CWE-87"] },
  { group: "CWE-GROUP-CMDI", cwes: ["CWE-77", "CWE-78", "CWE-88"] },
  { group: "CWE-GROUP-PATH", cwes: ["CWE-22", "CWE-23", "CWE-36", "CWE-73"] },
  { group: "CWE-GROUP-SECRETS", cwes: ["CWE-259", "CWE-321", "CWE-798"] },
  { group: "CWE-GROUP-CRYPTO", cwes: ["CWE-326", "CWE-327", "CWE-328", "CWE-916"] },
  { group: "CWE-GROUP-AUTHZ", cwes: ["CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863"] },
  { group: "CWE-GROUP-DESER", cwes: ["CWE-502"] },
  { group: "CWE-GROUP-SSRF", cwes: ["CWE-918"] },
  { group: "CWE-GROUP-XXE", cwes: ["CWE-611", "CWE-776"] },
];

const CWE_TO_GROUP = new Map<string, string>();
for (const family of CWE_EQUIVALENCE_FAMILIES) {
  for (const cwe of family.cwes) {
    CWE_TO_GROUP.set(cwe, family.group);
  }
}

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

const PASS_PRIORITY: Record<string, number> = {
  deterministic: 3,
  ast: 3,
  rule: 3,
  taint: 2,
  llm: 1,
  ai: 1,
};

function getLineNumber(finding: CrossPassFindingCandidate): number | null {
  const raw = finding.lineNumber ?? finding.line;
  return typeof raw === "number" && Number.isFinite(raw) ? raw : null;
}

function getSeverityRank(severity: string | null | undefined): number {
  if (!severity) return 0;
  return SEVERITY_RANK[severity.trim().toUpperCase()] ?? 0;
}

function getPassPriority(finding: CrossPassFindingCandidate): number {
  const raw = (finding.pass ?? finding.source ?? "").trim().toLowerCase();
  return PASS_PRIORITY[raw] ?? 0;
}

function buildFindingSignature(finding: CrossPassFindingCandidate): string {
  const file = normalizeFindingPath(finding.fileLocation);
  const line = getLineNumber(finding) ?? 0;
  const cwe = getCanonicalCwe(finding) || "NO-CWE";
  const pass = (finding.pass ?? finding.source ?? "unknown").trim().toLowerCase();
  const rule = (finding.ruleId ?? finding.title ?? "generic").trim().toLowerCase();
  return `${pass}:${rule}:${cwe}@${file}:${line}`;
}

export function getCweEquivalenceGroup(cwe: string | null | undefined): string | null {
  if (!cwe) return null;
  const canonical = extractCanonicalCwe({ cwe });
  if (!canonical) return null;
  return CWE_TO_GROUP.get(canonical) ?? canonical;
}

function getCanonicalCwe(finding: CrossPassFindingCandidate): string {
  return extractCanonicalCwe({
    cwe: finding.cwe ?? finding.cweId ?? null,
    title: finding.title ?? null,
  });
}

export function areCwesEquivalent(
  cweA: string | null | undefined,
  cweB: string | null | undefined,
): boolean {
  const groupA = getCweEquivalenceGroup(cweA);
  const groupB = getCweEquivalenceGroup(cweB);
  if (!groupA || !groupB) return false;
  return groupA === groupB;
}

function shouldClusterFindings(
  a: CrossPassFindingCandidate,
  b: CrossPassFindingCandidate,
  lineWindow: number,
): boolean {
  const pathA = normalizeFindingPath(a.fileLocation);
  const pathB = normalizeFindingPath(b.fileLocation);
  if (!pathA || pathA !== pathB) {
    return false;
  }

  const lineA = getLineNumber(a);
  const lineB = getLineNumber(b);
  if (lineA === null || lineB === null) {
    if (lineA !== lineB) return false;
  } else if (Math.abs(lineA - lineB) > lineWindow) {
    return false;
  }

  const cweA = getCanonicalCwe(a);
  const cweB = getCanonicalCwe(b);
  if (cweA && cweB) {
    return areCwesEquivalent(cweA, cweB);
  }

  // Fallback when CWE is absent on either finding: require identical normalized title or ruleId
  const titleA = (a.title ?? a.ruleId ?? "").trim().toLowerCase();
  const titleB = (b.title ?? b.ruleId ?? "").trim().toLowerCase();
  return Boolean(titleA && titleB && titleA === titleB);
}

function pickPrimaryFinding<T extends CrossPassFindingCandidate>(a: T, b: T): T {
  const sevA = getSeverityRank(a.severity);
  const sevB = getSeverityRank(b.severity);
  if (sevA !== sevB) return sevA > sevB ? a : b;

  const confA = typeof a.confidence === "number" ? a.confidence : 0;
  const confB = typeof b.confidence === "number" ? b.confidence : 0;
  if (confA !== confB) return confA > confB ? a : b;

  const passA = getPassPriority(a);
  const passB = getPassPriority(b);
  if (passA !== passB) return passA > passB ? a : b;

  return a;
}

function mergeCluster<T extends CrossPassFindingCandidate>(members: T[]): T {
  let primary = members[0];
  for (let i = 1; i < members.length; i++) {
    primary = pickPrimaryFinding(primary, members[i]);
  }

  const signatures = Array.from(new Set(members.map(buildFindingSignature)));
  const sources = Array.from(
    new Set(
      members
        .map((m) => (m.pass ?? m.source ?? "").trim())
        .filter((v): v is string => v.length > 0),
    ),
  );
  const complianceTags = Array.from(
    new Set(members.flatMap((m) => m.complianceTags ?? [])),
  );
  const lines = members
    .map(getLineNumber)
    .filter((n): n is number => n !== null);
  const equivalenceGroup =
    members.map((m) => getCweEquivalenceGroup(getCanonicalCwe(m))).find(Boolean) ?? null;

  return {
    ...primary,
    ...(complianceTags.length > 0 ? { complianceTags } : {}),
    crossPassMeta: {
      clusterSize: members.length,
      mergedSignatures: signatures,
      mergedSources: sources,
      equivalenceGroup,
      minLine: lines.length > 0 ? Math.min(...lines) : null,
      maxLine: lines.length > 0 ? Math.max(...lines) : null,
    },
  };
}

/**
 * Clusters and deduplicates findings across analysis passes (deterministic rules,
 * taint precheck, LLM) within a configurable `+-lineWindow` on the same file
 * when CWEs match or share an equivalence family.
 */
export function deduplicateCrossPassFindings<T extends CrossPassFindingCandidate>(
  findings: readonly T[],
  options: CrossPassDedupOptions = {},
): CrossPassDedupResult<T> {
  if (!Array.isArray(findings) || findings.length === 0) {
    return {
      findings: [],
      telemetry: { inputCount: 0, outputCount: 0, collapsedCount: 0, clustersMerged: 0 },
    };
  }

  const lineWindow = Math.max(0, Math.floor(options.lineWindow ?? 3));
  const clusters: T[][] = [];

  for (const finding of findings) {
    let matchedCluster: T[] | undefined;
    for (const cluster of clusters) {
      if (cluster.some((member) => shouldClusterFindings(member, finding, lineWindow))) {
        matchedCluster = cluster;
        break;
      }
    }
    if (matchedCluster) {
      matchedCluster.push(finding);
    } else {
      clusters.push([finding]);
    }
  }

  const deduped = clusters.map((cluster) => mergeCluster(cluster));
  const clustersMerged = clusters.filter((c) => c.length > 1).length;

  return {
    findings: deduped,
    telemetry: {
      inputCount: findings.length,
      outputCount: deduped.length,
      collapsedCount: findings.length - deduped.length,
      clustersMerged,
    },
  };
}

export function deduplicateCrossPassWithSeverityPreservation<T extends CrossPassFindingCandidate>(
  findings: readonly T[],
  options: CrossPassDedupOptions = {},
): CrossPassDedupResult<T> {
  const sorted = [...findings].sort(
    (a, b) => getSeverityRank(b.severity) - getSeverityRank(a.severity),
  );
  return deduplicateCrossPassFindings(sorted, options);
}
