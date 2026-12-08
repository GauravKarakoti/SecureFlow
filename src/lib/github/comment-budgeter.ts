import { maskFindingText } from "@/lib/armor/secret-masking";
import { severityRank } from "@/lib/severity";
import { sanitizeModelCommentMarkdown } from "./sanitize-comment-markdown";

export const GITHUB_MAX_COMMENT_CHARS = 65_535;
export const COMMENT_MARKER = "<!-- secureflow-report -->";

export interface CommentFindingItem {
  severity: string;
  title?: string;
  description?: string;
  fileLocation: string;
  lineStart?: number | null;
  cwe?: string | null;
  remediation?: string | null;
}

export function enforceCommentSizeBudget(
  body: string,
  maxChars: number = GITHUB_MAX_COMMENT_CHARS,
  marker: string = COMMENT_MARKER,
): string {
  if (body.length <= maxChars) return body;

  const hasMarker = body.includes(marker);
  const footer = "\n\n---\n*Output truncated to fit GitHub's 65,535-character comment limit.*";
  const prefix = hasMarker && !body.startsWith(marker) ? `${marker}\n\n` : "";
  const available = Math.max(0, maxChars - prefix.length - footer.length);

  let slice = body.slice(0, available);
  if (prefix && slice.includes(marker)) {
    slice = slice.replace(marker, "").trimStart();
  }
  return `${prefix}${slice}${footer}`.slice(0, maxChars);
}

export function renderSeverityGroupedComment(
  findings: readonly CommentFindingItem[],
  options: { maxChars?: number; title?: string; marker?: string } = {},
): string {
  const maxChars = Math.max(512, Math.floor(options.maxChars ?? GITHUB_MAX_COMMENT_CHARS));
  const marker = options.marker ?? COMMENT_MARKER;
  const heading = options.title ?? "### SecureFlow Security Report";

  const sorted = [...findings].sort((a, b) => {
    const sDiff = severityRank(a.severity) - severityRank(b.severity);
    if (sDiff !== 0) return sDiff;
    const fDiff = a.fileLocation.localeCompare(b.fileLocation);
    if (fDiff !== 0) return fDiff;
    return (a.lineStart ?? 0) - (b.lineStart ?? 0);
  });

  const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of sorted) {
    const sev = String(f.severity || "MEDIUM").toUpperCase();
    counts[sev] = (counts[sev] ?? 0) + 1;
  }

  const headerLines = [
    marker,
    "",
    heading,
    "",
    `| Severity | Count |`,
    `| :--- | ---: |`,
    `| CRITICAL | ${counts.CRITICAL} |`,
    `| HIGH | ${counts.HIGH} |`,
    `| MEDIUM | ${counts.MEDIUM} |`,
    `| LOW | ${counts.LOW} |`,
    "",
  ];

  let out = headerLines.join("\n");
  if (sorted.length === 0) {
    return enforceCommentSizeBudget(`${out}No security findings detected.\n`, maxChars, marker);
  }

  let included = 0;
  for (let i = 0; i < sorted.length; i++) {
    const f = sorted[i]!;
    const sev = String(f.severity || "MEDIUM").toUpperCase();
    const loc = f.lineStart ? `${f.fileLocation}:${f.lineStart}` : f.fileLocation;
    const summary = sanitizeModelCommentMarkdown(
      maskFindingText(f.title || f.description || "Security finding"),
    ).slice(0, 140);
    const cweTag = f.cwe ? ` (${f.cwe})` : "";
    const rem = f.remediation
      ? `\n<details><summary>Remediation</summary>\n\n${sanitizeModelCommentMarkdown(maskFindingText(f.remediation))}\n\n</details>\n`
      : "";
    const block = `- **${sev}**${cweTag} \`${loc}\`: ${summary}${rem}\n`;

    const reserve = 120;
    if (out.length + block.length + reserve > maxChars) {
      const omitted = sorted.length - included;
      out += `\n*...and ${omitted} lower-priority finding(s) omitted to fit GitHub's ${maxChars}-character limit.*\n`;
      return out.slice(0, maxChars);
    }

    out += block;
    included += 1;
  }

  return enforceCommentSizeBudget(out, maxChars, marker);
}
