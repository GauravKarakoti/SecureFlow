import { createHash } from "node:crypto";
import { resolveCwe } from "@/lib/cwe";
import { severityRank } from "@/lib/severity";
import type { EnrichedScanFinding } from "./scan-persistence";
import { deduplicateCrossPassFindings } from "./cross-pass-dedup";

export interface FindingDedupTelemetry {
  inputCount: number;
  outputCount: number;
  collapsedCount: number;
  groupsMerged: number;
}

export interface DeduplicateFindingsResult<T extends EnrichedScanFinding> {
  findings: T[];
  telemetry: FindingDedupTelemetry;
}

export interface DeduplicateFindingsOptions {
  repositoryId?: string;
  enableCrossPass?: boolean;
  crossPassLineWindow?: number;
}

export function normalizeFindingPath(fileLocation: string | null | undefined): string {
  if (!fileLocation) return "";
  const withoutLine = String(fileLocation).replace(/:\d+(?:-\d+)?$/, "");
  return withoutLine
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/|\/)+/, "")
    .replace(/\/+/g, "/")
    .trim();
}

export function normalizeFindingSnippet(snippet: string | null | undefined): string {
  if (!snippet) return "";
  return String(snippet).replace(/\r\n?/g, "\n").replace(/\s+/g, " ").trim();
}

export function extractCanonicalCwe(finding: {
  cwe?: string | null;
  title?: string | null;
  description?: string | null;
  type?: string | null;
}): string {
  if (finding.cwe) {
    const match = String(finding.cwe)
      .toUpperCase()
      .match(/CWE-(\d+)/);
    if (match) return `CWE-${match[1]}`;
  }
  const resolved = resolveCwe({
    cwe: finding.cwe ?? undefined,
    title: finding.title ?? "",
    description: finding.description ?? "",
    type: finding.type ?? "",
  });
  return resolved ? resolved.toUpperCase() : "";
}

export function computeCrossCommitKey(
  finding: Pick<
    EnrichedScanFinding,
    "fileLocation" | "type" | "codeSnippet" | "cwe" | "title" | "description"
  >,
  repositoryId?: string,
): string {
  const normPath = normalizeFindingPath(finding.fileLocation);
  const normSnippet = normalizeFindingSnippet(finding.codeSnippet);
  const cweKey = extractCanonicalCwe(finding);
  const typeKey = String(finding.type ?? "")
    .trim()
    .toUpperCase();
  const identity =
    cweKey ||
    typeKey ||
    String(finding.title ?? "")
      .trim()
      .toLowerCase();
  const payload = [repositoryId ?? "", normPath, identity, normSnippet].join("\0");
  return createHash("sha256").update(payload).digest("hex");
}

function confidenceValue(finding: EnrichedScanFinding): number {
  if (typeof finding.confidenceScore === "number" && Number.isFinite(finding.confidenceScore)) {
    return finding.confidenceScore;
  }
  const tier = String(finding.confidence ?? "").toUpperCase();
  if (tier === "HIGH") return 0.9;
  if (tier === "MEDIUM") return 0.6;
  if (tier === "LOW") return 0.3;
  return 0;
}

function mergeTwoFindings<T extends EnrichedScanFinding>(primary: T, secondary: T): T {
  const primarySev = severityRank(primary.severity);
  const secondarySev = severityRank(secondary.severity);
  const primaryConf = confidenceValue(primary);
  const secondaryConf = confidenceValue(secondary);

  const pickSecondaryAsBase =
    secondarySev < primarySev || (secondarySev === primarySev && secondaryConf > primaryConf);

  const winner = pickSecondaryAsBase ? secondary : primary;
  const loser = pickSecondaryAsBase ? primary : secondary;

  const mergedComplianceTags = Array.from(
    new Set([
      ...(Array.isArray(primary.complianceTags) ? primary.complianceTags : []),
      ...(Array.isArray(secondary.complianceTags) ? secondary.complianceTags : []),
    ]),
  );

  const mergedExplanation = winner.explanation ?? loser.explanation;
  const mergedRemediation = winner.remediation ?? loser.remediation;
  const mergedNote =
    winner.note && loser.note && winner.note !== loser.note
      ? `${winner.note}; ${loser.note}`
      : (winner.note ?? loser.note);

  return {
    ...winner,
    cwe: winner.cwe || loser.cwe,
    fingerprint: primary.fingerprint ?? secondary.fingerprint,
    confidenceScore: Math.max(primaryConf, secondaryConf) || winner.confidenceScore,
    ...(mergedExplanation !== undefined ? { explanation: mergedExplanation } : {}),
    ...(mergedRemediation !== undefined ? { remediation: mergedRemediation } : {}),
    ...(mergedNote !== undefined ? { note: mergedNote } : {}),
    ...(mergedComplianceTags.length > 0 ? { complianceTags: mergedComplianceTags } : {}),
  };
}

export function deduplicateFindings<T extends EnrichedScanFinding>(
  findings: readonly T[],
  options: DeduplicateFindingsOptions = {},
): DeduplicateFindingsResult<T> {
  if (!Array.isArray(findings) || findings.length === 0) {
    return {
      findings: [],
      telemetry: { inputCount: 0, outputCount: 0, collapsedCount: 0, groupsMerged: 0 },
    };
  }

  const byKey = new Map<string, { item: T; count: number }>();
  const orderedKeys: string[] = [];

  for (const finding of findings) {
    const key = computeCrossCommitKey(finding, options.repositoryId);
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, { item: { ...finding }, count: 1 });
      orderedKeys.push(key);
    } else {
      existing.item = mergeTwoFindings(existing.item, finding);
      existing.count += 1;
    }
  }

  const deduped: T[] = [];
  let groupsMerged = 0;
  for (const key of orderedKeys) {
    const entry = byKey.get(key)!;
    deduped.push(entry.item);
    if (entry.count > 1) {
      groupsMerged += 1;
    }
  }

  const finalFindings = options.enableCrossPass
    ? deduplicateCrossPassFindings(deduped, {
        lineWindow: options.crossPassLineWindow,
      }).findings
    : deduped;

  return {
    findings: finalFindings,
    telemetry: {
      inputCount: findings.length,
      outputCount: finalFindings.length,
      collapsedCount: findings.length - finalFindings.length,
      groupsMerged,
    },
  };
}
