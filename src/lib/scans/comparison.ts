import type { Dependency } from "@/types/sbom";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { diffSbomSnapshots, type SbomDiffResult } from "@/lib/sbom/sbom-diff";
import {
  classifyScanComparisonDelta,
  type CrossScanDeltaReport,
} from "./cache-invalidation-matrix";
import { checkScanEpochsCompatible } from "./invalidation-comparison-guard";

/**
 * Scan Comparison Logic (#1923)
 *
 * Compares two scans of the same pull request by their finding fingerprints to classify:
 * - NEW: Findings present in the target scan that were not in the base scan.
 * - FIXED: Findings present in the base scan that are no longer in the target scan.
 * - UNCHANGED: Findings present in both scans.
 *
 * Scans that are marked failed or partial (e.g. files skipped due to size or timeout)
 * are rejected as not comparable with a descriptive message.
 */

export interface ScanFindingItem {
  id: string;
  fingerprint: string;
  type: string;
  severity: string;
  fileLocation: string;
  lineStart?: number | null;
  lineEnd?: number | null;
  codeSnippet?: string | null;
  explanation?: string | null;
  remediation?: string | null;
  createdAt?: Date | string;
}

export interface ComparableScanInput {
  id: string;
  headSha?: string | null;
  createdAt: Date | string;
  riskScore?: number;
  policyDecision?: string;
  findings: ScanFindingItem[];
  isPartial?: boolean;
  isFailed?: boolean;
  status?: string;
  totalFiles?: number;
  scannedFiles?: number;
  error?: string | null;
  dependencies?: Dependency[];
}

export type FindingDiffStatus = "NEW" | "FIXED" | "UNCHANGED";

export interface SeverityCounts {
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
  [key: string]: number;
}

export interface DiffGroup {
  status: FindingDiffStatus;
  count: number;
  severityCounts: SeverityCounts;
  findings: ScanFindingItem[];
}

export interface ScanComparisonMetadata {
  id: string;
  headSha?: string | null;
  createdAt: Date | string;
  riskScore?: number;
  policyDecision?: string;
  status?: string;
  totalFiles?: number;
  scannedFiles?: number;
  isPartial?: boolean;
  isFailed?: boolean;
}

export interface ScanComparisonResult {
  isComparable: boolean;
  incomparableReason?: string;
  baseScan: ScanComparisonMetadata;
  targetScan: ScanComparisonMetadata;
  summary: {
    newCount: number;
    fixedCount: number;
    unchangedCount: number;
    newSeverityCounts: SeverityCounts;
    fixedSeverityCounts: SeverityCounts;
    unchangedSeverityCounts: SeverityCounts;
  };
  groups: {
    new: DiffGroup;
    fixed: DiffGroup;
    unchanged: DiffGroup;
  };
  sbomDiff?: SbomDiffResult;
}

/**
 * Checks whether a gateConfig metadata blob records skipped files or a partial scan.
 */
export function isGateConfigPartial(gateConfig: unknown): boolean {
  if (!gateConfig || typeof gateConfig !== "object") return false;
  const gc = gateConfig as Record<string, unknown>;
  if (gc.isPartialScan === true) return true;
  if (Array.isArray(gc.skippedFiles) && gc.skippedFiles.length > 0) return true;
  return false;
}

/**
 * Masks sensitive values in finding text fields before comparison output leaves the server.
 */
export function sanitizeFindingForComparison(finding: ScanFindingItem): ScanFindingItem {
  return {
    ...finding,
    ...(typeof finding.codeSnippet === "string"
      ? { codeSnippet: maskFindingText(finding.codeSnippet) }
      : {}),
    ...(typeof finding.explanation === "string"
      ? { explanation: maskFindingText(finding.explanation) }
      : {}),
    ...(typeof finding.remediation === "string"
      ? { remediation: maskFindingText(finding.remediation) }
      : {}),
  };
}

/**
 * Maps a database ScanResult row into a ComparableScanInput.
 */
export function mapScanResultToComparableInput(scanResult: {
  id: string;
  headSha?: string | null;
  createdAt: Date | string;
  riskScore?: number;
  policyDecision?: string;
  gateConfig?: unknown;
  findings?: ScanFindingItem[];
}): ComparableScanInput {
  return {
    id: scanResult.id,
    headSha: scanResult.headSha,
    createdAt: scanResult.createdAt,
    riskScore: scanResult.riskScore,
    policyDecision: scanResult.policyDecision,
    findings: scanResult.findings || [],
    isPartial: isGateConfigPartial(scanResult.gateConfig),
    status: "COMPLETED",
  };
}

/**
 * Checks whether a scan failed to execute or complete.
 */
export function isScanFailed(scan: ComparableScanInput): boolean {
  if (scan.isFailed) return true;
  if (typeof scan.status === "string" && scan.status.toUpperCase() === "FAILED") return true;
  if (typeof scan.error === "string" && scan.error.trim().length > 0) return true;
  return false;
}

/**
 * Checks whether a scan is partial (e.g., some files skipped due to deadline or size).
 */
export function isScanPartial(scan: ComparableScanInput): boolean {
  if (scan.isPartial) return true;
  if (typeof scan.status === "string" && scan.status.toUpperCase() === "PARTIAL") return true;
  if (
    typeof scan.totalFiles === "number" &&
    typeof scan.scannedFiles === "number" &&
    scan.totalFiles > 0 &&
    scan.scannedFiles < scan.totalFiles
  ) {
    return true;
  }
  return false;
}

/**
 * Initializes empty severity counts.
 */
export function createEmptySeverityCounts(): SeverityCounts {
  return {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
}

/**
 * Computes severity counts for a collection of findings.
 */
export function computeSeverityCounts(findings: readonly ScanFindingItem[]): SeverityCounts {
  const counts = createEmptySeverityCounts();
  for (const f of findings) {
    const raw = (f.severity || "LOW").toUpperCase();
    counts[raw] = (counts[raw] || 0) + 1;
  }
  return counts;
}

/**
 * Creates scan metadata snapshot for comparison output.
 */
function extractScanMetadata(scan: ComparableScanInput): ScanComparisonMetadata {
  return {
    id: scan.id,
    headSha: scan.headSha,
    createdAt: scan.createdAt,
    riskScore: scan.riskScore,
    policyDecision: scan.policyDecision,
    status: scan.status,
    totalFiles: scan.totalFiles,
    scannedFiles: scan.scannedFiles,
    isPartial: isScanPartial(scan),
    isFailed: isScanFailed(scan),
  };
}

/** A fingerprint identifies a finding across scans; an unfingerprinted row uses its stable ID. */
function findingIdentity(finding: ScanFindingItem): string {
  const fingerprint = finding.fingerprint?.trim();
  return fingerprint ? `fingerprint:${fingerprint}` : `id:${finding.id}`;
}

const SEVERITY_PRIORITY: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

/** Prefer the highest severity, then the most populated metadata, then a stable tie-breaker. */
function compareRepresentatives(a: ScanFindingItem, b: ScanFindingItem): number {
  const severityA = SEVERITY_PRIORITY[a.severity?.toUpperCase()] ?? 0;
  const severityB = SEVERITY_PRIORITY[b.severity?.toUpperCase()] ?? 0;
  if (severityA !== severityB) return severityA - severityB;

  const metadata = (finding: ScanFindingItem) =>
    [
      finding.lineStart,
      finding.lineEnd,
      finding.codeSnippet?.trim(),
      finding.explanation?.trim(),
      finding.remediation?.trim(),
      finding.createdAt,
    ].filter((value) => value !== null && value !== undefined && value !== "").length;
  const metadataA = metadata(a);
  const metadataB = metadata(b);
  if (metadataA !== metadataB) return metadataA - metadataB;

  const stableKey = (finding: ScanFindingItem) =>
    JSON.stringify([
      finding.id,
      finding.fingerprint,
      finding.type,
      finding.severity,
      finding.fileLocation,
      finding.lineStart,
      finding.lineEnd,
      finding.codeSnippet,
      finding.explanation,
      finding.remediation,
      finding.createdAt,
    ]);
  const keyA = stableKey(a);
  const keyB = stableKey(b);
  return keyA < keyB ? 1 : keyA > keyB ? -1 : 0;
}

/** Reconcile duplicate rows without changing the input or depending on their order. */
function canonicalFindings(findings: readonly ScanFindingItem[]): Map<string, ScanFindingItem> {
  const byIdentity = new Map<string, ScanFindingItem>();
  for (const finding of findings) {
    const identity = findingIdentity(finding);
    const current = byIdentity.get(identity);
    if (!current || compareRepresentatives(finding, current) > 0) {
      byIdentity.set(identity, finding);
    }
  }
  return new Map([...byIdentity].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}

/**
 * Compares two scans of the same PR and groups results into New, Fixed, and Unchanged.
 *
 * @param baseScan The baseline / earlier scan.
 * @param targetScan The target / later scan.
 */
export function compareScans(
  baseScan: ComparableScanInput,
  targetScan: ComparableScanInput,
): ScanComparisonResult {
  const baseMeta = extractScanMetadata(baseScan);
  const targetMeta = extractScanMetadata(targetScan);

  const emptySummary = {
    newCount: 0,
    fixedCount: 0,
    unchangedCount: 0,
    newSeverityCounts: createEmptySeverityCounts(),
    fixedSeverityCounts: createEmptySeverityCounts(),
    unchangedSeverityCounts: createEmptySeverityCounts(),
  };

  const emptyGroups = {
    new: {
      status: "NEW" as const,
      count: 0,
      severityCounts: createEmptySeverityCounts(),
      findings: [],
    },
    fixed: {
      status: "FIXED" as const,
      count: 0,
      severityCounts: createEmptySeverityCounts(),
      findings: [],
    },
    unchanged: {
      status: "UNCHANGED" as const,
      count: 0,
      severityCounts: createEmptySeverityCounts(),
      findings: [],
    },
  };

  // Check failed scans
  if (isScanFailed(baseScan)) {
    return {
      isComparable: false,
      incomparableReason: "Base scan failed and cannot be compared.",
      baseScan: baseMeta,
      targetScan: targetMeta,
      summary: emptySummary,
      groups: emptyGroups,
    };
  }

  if (isScanFailed(targetScan)) {
    return {
      isComparable: false,
      incomparableReason: "Target scan failed and cannot be compared.",
      baseScan: baseMeta,
      targetScan: targetMeta,
      summary: emptySummary,
      groups: emptyGroups,
    };
  }

  // Check partial scans
  if (isScanPartial(baseScan)) {
    return {
      isComparable: false,
      incomparableReason:
        "Base scan is a partial scan (some files were skipped) and cannot be compared.",
      baseScan: baseMeta,
      targetScan: targetMeta,
      summary: emptySummary,
      groups: emptyGroups,
    };
  }

  if (isScanPartial(targetScan)) {
    return {
      isComparable: false,
      incomparableReason:
        "Target scan is a partial scan (some files were skipped) and cannot be compared.",
      baseScan: baseMeta,
      targetScan: targetMeta,
      summary: emptySummary,
      groups: emptyGroups,
    };
  }

  const baseFindings = canonicalFindings(baseScan.findings || []);
  const targetFindings = canonicalFindings(targetScan.findings || []);

  const newFindings: ScanFindingItem[] = [];
  const unchangedFindings: ScanFindingItem[] = [];
  const fixedFindings: ScanFindingItem[] = [];

  // Findings in target: either UNCHANGED or NEW
  for (const [identity, f] of targetFindings) {
    const sanitized = sanitizeFindingForComparison(f);
    if (baseFindings.has(identity)) {
      unchangedFindings.push(sanitized);
    } else {
      newFindings.push(sanitized);
    }
  }

  // Findings in base: if not in target, then FIXED
  for (const [identity, f] of baseFindings) {
    if (!targetFindings.has(identity)) {
      fixedFindings.push(sanitizeFindingForComparison(f));
    }
  }

  const newSeverityCounts = computeSeverityCounts(newFindings);
  const fixedSeverityCounts = computeSeverityCounts(fixedFindings);
  const unchangedSeverityCounts = computeSeverityCounts(unchangedFindings);

  const hasDependencies =
    Array.isArray(baseScan.dependencies) || Array.isArray(targetScan.dependencies);
  const sbomDiff = hasDependencies
    ? diffSbomSnapshots(baseScan.dependencies ?? [], targetScan.dependencies ?? [])
    : undefined;

  return {
    isComparable: true,
    baseScan: baseMeta,
    targetScan: targetMeta,
    summary: {
      newCount: newFindings.length,
      fixedCount: fixedFindings.length,
      unchangedCount: unchangedFindings.length,
      newSeverityCounts,
      fixedSeverityCounts,
      unchangedSeverityCounts,
    },
    groups: {
      new: {
        status: "NEW",
        count: newFindings.length,
        severityCounts: newSeverityCounts,
        findings: newFindings,
      },
      fixed: {
        status: "FIXED",
        count: fixedFindings.length,
        severityCounts: fixedSeverityCounts,
        findings: fixedFindings,
      },
      unchanged: {
        status: "UNCHANGED",
        count: unchangedFindings.length,
        severityCounts: unchangedSeverityCounts,
        findings: unchangedFindings,
      },
    },
    ...(sbomDiff ? { sbomDiff } : {}),
  };
}

/**
 * Runs `compareScans()` and attaches a deterministic REGRESSED/IMPROVED/UNCHANGED
 * delta classification report.
 */
export function compareScansWithDelta(
  baseScan: ComparableScanInput,
  targetScan: ComparableScanInput,
): ScanComparisonResult & { delta: CrossScanDeltaReport } {
  const comparison = compareScans(baseScan, targetScan);
  return {
    ...comparison,
    delta: classifyScanComparisonDelta(comparison),
  };
}

export function compareScansWithEpochGuard(
  baseScan: ComparableScanInput & { ruleEngineVersion: string; policyHash: string },
  targetScan: ComparableScanInput & { ruleEngineVersion: string; policyHash: string },
): ScanComparisonResult & { epochCompatible: boolean } {
  const epochCheck = checkScanEpochsCompatible(baseScan, targetScan);
  const baseResult = compareScans(baseScan, targetScan);
  if (!epochCheck.compatible) {
    return {
      ...baseResult,
      isComparable: false,
      incomparableReason: `INCOMPATIBLE_EPOCHS: mismatched ${epochCheck.mismatches.join(", ")}`,
      epochCompatible: false,
    };
  }
  return { ...baseResult, epochCompatible: true };
}
