import { maskSecrets } from "@/lib/armor/secret-masking";
import { extractPresetFromComplianceTags } from "@/lib/policies/presets";

export const DEFAULT_SUMMARY_REMEDIATION = "Follow standard security practices to resolve this.";

export interface FindingSummaryInput {
  type: string;
  severity: string;
  fileLocation: string;
  lineStart?: number | null;
  lineEnd?: number | null;
  remediation?: string | null;
  codeSnippet?: string | null;
  cwe?: string | null;
  presetName?: string | null;
  complianceTags?: readonly string[] | null;
  policyName?: string | null;
}

export interface BuildFindingSummaryOptions {
  /**
   * Controls whether the masked code snippet is appended.
   * Defaults to `false` so code snippets are excluded unless explicitly requested (#2589).
   */
  includeSnippet?: boolean;
}

function formatFindingFileLocation(
  fileLocation: string,
  lineStart?: number | null,
  lineEnd?: number | null,
): string {
  const base = fileLocation?.trim() || "Unknown file";
  if (lineStart == null || !Number.isFinite(lineStart)) {
    return base;
  }
  if (lineEnd != null && Number.isFinite(lineEnd) && lineEnd !== lineStart) {
    return `${base}:${lineStart}-${lineEnd}`;
  }
  return `${base}:${lineStart}`;
}

export function resolveFindingPolicyLabel(
  finding: Pick<
    FindingSummaryInput,
    "type" | "cwe" | "presetName" | "complianceTags" | "policyName"
  >,
): string {
  const explicitPolicy =
    finding.policyName?.trim() ||
    finding.presetName?.trim() ||
    extractPresetFromComplianceTags(finding.complianceTags)?.presetName?.trim() ||
    null;

  const baseType = finding.type?.trim() || "SECURITY_FINDING";
  const cwe = finding.cwe?.trim();

  if (explicitPolicy) {
    return cwe ? `${explicitPolicy} (${baseType}, ${cwe})` : `${explicitPolicy} (${baseType})`;
  }

  return cwe ? `${baseType} (${cwe})` : baseType;
}

/**
 * Formats a finding into a clean plain-text summary suitable for issue trackers and chat.
 * Includes Policy, File, Severity, and masked Remediation; excludes code snippets unless
 * `options.includeSnippet` is explicitly set to `true`.
 */
export function buildFindingSummaryText(
  finding: FindingSummaryInput,
  options: BuildFindingSummaryOptions = {},
): string {
  const policyLabel = resolveFindingPolicyLabel(finding);
  const fileLabel = formatFindingFileLocation(
    finding.fileLocation,
    finding.lineStart,
    finding.lineEnd,
  );
  const severityLabel = finding.severity?.trim().toUpperCase() || "UNKNOWN";
  const rawRemediation = finding.remediation?.trim() || DEFAULT_SUMMARY_REMEDIATION;
  const safeRemediation = maskSecrets(rawRemediation);

  const lines = [
    `Policy: ${policyLabel}`,
    `File: ${fileLabel}`,
    `Severity: ${severityLabel}`,
    `Remediation: ${safeRemediation}`,
  ];

  if (options.includeSnippet === true) {
    const trimmedSnippet = finding.codeSnippet?.trim();
    if (trimmedSnippet) {
      lines.push("", "Code Snippet:", maskSecrets(trimmedSnippet));
    }
  }

  return lines.join("\n");
}
