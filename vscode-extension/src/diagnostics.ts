import type { FindingSeverity, ParsedFinding, ScanMode } from "./types";

export interface MinimalDiagnosticRange {
  startLine: number;
  startChar: number;
  endLine: number;
  endChar: number;
}

export interface MinimalDiagnostic {
  range: MinimalDiagnosticRange;
  severity: number; // 0 = Error, 1 = Warning, 2 = Information
  message: string;
  source: string;
  code: string;
}

export function shouldAutoScanOnSave(scanMode: ScanMode | string | undefined): boolean {
  return (scanMode ?? "onSave") === "onSave";
}

export function mapSeverityToVsCodeNumber(severity: FindingSeverity): 0 | 1 | 2 {
  if (severity === "CRITICAL" || severity === "HIGH") return 0; // Error
  if (severity === "MEDIUM") return 1; // Warning
  return 2; // Information
}

export function buildDiagnosticSpec(finding: ParsedFinding, lineLength = 120): MinimalDiagnostic {
  const zeroBasedStart = Math.max(0, finding.line - 1);
  const zeroBasedEnd = Math.max(zeroBasedStart, finding.endLine - 1);
  const endChar = Math.max(1, lineLength);

  return {
    range: {
      startLine: zeroBasedStart,
      startChar: 0,
      endLine: zeroBasedEnd,
      endChar,
    },
    severity: mapSeverityToVsCodeNumber(finding.severity),
    message: `[${finding.severity}] ${finding.explanation} — Fix: ${finding.suggestedFix}`,
    source: "SecureFlow",
    code: finding.ruleId,
  };
}

export function buildHoverMarkdownText(findingsOnLine: readonly ParsedFinding[]): string {
  if (findingsOnLine.length === 0) return "";
  return findingsOnLine
    .map((f) => {
      const parts = [
        `**SecureFlow [${f.severity}]** \`${f.ruleId}\``,
        `**Explanation:** ${f.explanation}`,
        `**Suggested Fix:** ${f.suggestedFix}`,
      ];
      if (f.helpUrl) {
        parts.push(`[Documentation](${f.helpUrl})`);
      }
      return parts.join("\n\n");
    })
    .join("\n\n---\n\n");
}
