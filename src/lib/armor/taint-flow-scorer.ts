/**
 * Deterministic taint-source-to-sink precheck flow scorer (#2744).
 */
import type { ScanFinding } from "@/lib/armor/scanner";
import { scoreInterProceduralTaintPath } from "./taint-sanitizer-guard";

export interface TaintFlowScore {
  score: number;
  priorityTier: "P0_CRITICAL" | "P1_HIGH" | "P2_MEDIUM" | "P3_LOW";
  hasDirectSource: boolean;
  isSensitivePath: boolean;
  bypassDetected?: boolean;
  bypassReasons?: string[];
}

export interface ScoredTaintFinding extends ScanFinding {
  taintScore: TaintFlowScore;
}

const SEVERITY_BASE: Record<string, number> = {
  CRITICAL: 50,
  HIGH: 35,
  MEDIUM: 20,
  LOW: 10,
};

const SENSITIVE_FILE_RE =
  /(?:auth|login|session|admin|payment|checkout|webhook|exec|shell|sql|query|route\.ts|controller)/i;

const DIRECT_SOURCE_RE =
  /\b(?:req\.(?:query|body|params|headers|cookies)|searchParams\.get|process\.env)\b/;

export function scoreTaintFinding(finding: ScanFinding): TaintFlowScore {
  const sevScore = SEVERITY_BASE[String(finding.severity).toUpperCase()] ?? 15;
  const isHighConf = String(finding.confidence).toUpperCase() === "HIGH";
  const hasDirectSource =
    DIRECT_SOURCE_RE.test(finding.codeSnippet ?? "") ||
    /untrusted source reaches/i.test(finding.confidenceReason ?? "");
  const isSensitivePath = SENSITIVE_FILE_RE.test(finding.fileLocation ?? "");
  const pathMeta = scoreInterProceduralTaintPath({
    codeSnippet: finding.codeSnippet,
    confidenceReason: finding.confidenceReason,
    matchedSignatures: finding.matchedSignatures,
  });

  const raw =
    sevScore +
    (isHighConf ? 25 : 5) +
    (hasDirectSource ? 15 : 0) +
    (isSensitivePath ? 10 : 0) +
    pathMeta.scoreBoost;

  const score = Math.min(100, Math.max(0, raw));
  const priorityTier: TaintFlowScore["priorityTier"] =
    score >= 85
      ? "P0_CRITICAL"
      : score >= 65
        ? "P1_HIGH"
        : score >= 40
          ? "P2_MEDIUM"
          : "P3_LOW";

  return {
    score,
    priorityTier,
    hasDirectSource,
    isSensitivePath,
    ...(pathMeta.bypassDetected
      ? {
          bypassDetected: true,
          bypassReasons: pathMeta.bypassReasons,
        }
      : {}),
  };
}

export function rankTaintFindings(
  findings: readonly ScanFinding[],
): ScoredTaintFinding[] {
  return findings
    .map((f) => ({
      ...f,
      taintScore: scoreTaintFinding(f),
    }))
    .sort(
      (a, b) =>
        b.taintScore.score - a.taintScore.score ||
        (a.fileLocation ?? "").localeCompare(b.fileLocation ?? "") ||
        (a.lineStart ?? 0) - (b.lineStart ?? 0),
    );
}
