import { maskFindingText } from "@/lib/armor/secret-masking";
import { severityRank } from "@/lib/severity";
import { sanitizeModelCommentMarkdown } from "./sanitize-comment-markdown";

export const GITHUB_MAX_COMMENT_CHARS = 65_535;
export const SAFE_COMMENT_MAX_BYTES = 64_000;
export const COMMENT_MARKER = "<!-- secureflow-report -->";

export interface CommentFindingItem {
  severity: string;
  title?: string;
  description?: string;
  fileLocation: string;
  lineStart?: number | null;
  cwe?: string | null;
  remediation?: string | null;
  isShadow?: boolean;
  shadowPolicyName?: string | null;
}

function truncateUtf8Safe(text: string, maxBytes: number): string {
  if (Buffer.byteLength(text, "utf8") <= maxBytes && text.length <= maxBytes) {
    return text;
  }
  let cut = Buffer.from(text, "utf8").subarray(0, Math.max(0, maxBytes)).toString("utf8");
  if (cut.endsWith("\uFFFD")) {
    cut = cut.slice(0, -1);
  }
  return cut.length > maxBytes ? cut.slice(0, maxBytes) : cut;
}

export function enforceCommentSizeBudget(
  body: string,
  maxChars: number = SAFE_COMMENT_MAX_BYTES,
  marker: string = COMMENT_MARKER,
): string {
  const limit = Math.min(GITHUB_MAX_COMMENT_CHARS, Math.max(128, Math.floor(maxChars)));
  if (body.length <= limit && Buffer.byteLength(body, "utf8") <= limit) return body;

  const hasMarker = body.includes(marker);
  const footer =
    "\n\n---\n*Output truncated to stay within GitHub's comment size limit — view the full report in the SecureFlow dashboard.*";
  const prefix = hasMarker && !body.startsWith(marker) ? `${marker}\n\n` : "";
  const available = Math.max(
    0,
    limit - Buffer.byteLength(prefix, "utf8") - Buffer.byteLength(footer, "utf8"),
  );

  let slice = truncateUtf8Safe(body, available);
  if (prefix && slice.includes(marker)) {
    slice = slice.replace(marker, "").trimStart();
  }
  return truncateUtf8Safe(`${prefix}${slice}${footer}`, limit);
}

export function renderSeverityGroupedComment(
  findings: readonly CommentFindingItem[],
  options: { maxChars?: number; title?: string; marker?: string } = {},
): string {
  const maxChars = Math.min(
    GITHUB_MAX_COMMENT_CHARS,
    Math.max(512, Math.floor(options.maxChars ?? SAFE_COMMENT_MAX_BYTES)),
  );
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
    const shadowTag = f.isShadow
      ? ` \`[SHADOW${f.shadowPolicyName ? `: ${sanitizeModelCommentMarkdown(maskFindingText(f.shadowPolicyName))}` : ""}]\``
      : "";
    const rem = f.remediation
      ? `\n<details><summary>Remediation</summary>\n\n${sanitizeModelCommentMarkdown(maskFindingText(f.remediation))}\n\n</details>\n`
      : "";
    const block = `- **${sev}**${shadowTag}${cweTag} \`${loc}\`: ${summary}${rem}\n`;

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
