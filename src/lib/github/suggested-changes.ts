/**
 * GitHub Suggested Changes for Inline PR Review Comments (#2005)
 *
 * Formats findings with clean single-line or few-line safe replacements as
 * GitHub ```suggestion blocks on the exact diff lines, allowing reviewers
 * to apply the fix with one click directly in GitHub.
 *
 * Constraints & Guarantees:
 *  - Only lines inside the PR diff receive suggestions.
 *  - Skip multi-file or ambiguous fixes.
 *  - Never include secret values or credentials.
 *  - Per-PR limit is strictly enforced.
 *  - Opt-in per repository via `.secureflow.json`.
 */

import { severityBadge } from "@/lib/severity";
import { resolvePolicyGuidance } from "@/lib/policies/built-in";
import { SECRET_FAMILIES } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { sanitizeHttpsUrl, sanitizeModelCommentMarkdown } from "./sanitize-comment-markdown";
import type { ScanFinding } from "@/lib/armor/scanner";
import type { EnrichedScanFinding } from "@/lib/scanner/scan-persistence";
import {
  type SuggestionsConfig,
  DEFAULT_MAX_SUGGESTIONS,
  DEFAULT_MAX_INLINE_COMMENTS,
  resolveSuggestionsConfig,
} from "@/lib/scanner/gate-config";

export {
  type SuggestionsConfig,
  DEFAULT_MAX_SUGGESTIONS,
  DEFAULT_MAX_INLINE_COMMENTS,
  resolveSuggestionsConfig,
};

export const SECUREFLOW_INLINE_COMMENT_MARKER = "<!-- secureflow-inline-comment -->";

export function getInlineFindingMarker(fingerprintOrId: string): string {
  return `<!-- secureflow-inline-finding: ${fingerprintOrId} -->`;
}

export interface InlineComment {
  path: string;
  line: number;
  start_line?: number;
  start_side?: "RIGHT";
  side?: "RIGHT";
  body: string;
  hasSuggestion?: boolean;
}

export interface BuildInlineCommentsResult {
  inlineComments: InlineComment[];
  summaryFindings: (ScanFinding | EnrichedScanFinding)[];
  suggestionsAppliedCount: number;
  skippedDuplicatesCount?: number;
}

/**
 * Checks if text contains obvious secret values or markers that should never
 * be suggested as code changes.
 */
export function containsSecretValues(text: string): boolean {
  if (!text) return false;
  if (/\[REDACTED(?:_[A-Z0-9_]+)?\]|\*{3,}|<REDACTED>/i.test(text)) return true;

  for (const family of SECRET_FAMILIES) {
    family.pattern.lastIndex = 0;
    if (family.pattern.test(text)) {
      return true;
    }
  }

  return false;
}

/**
 * Checks whether a proposed fix is ambiguous or conversational rather than a
 * concrete, safe replacement.
 */
export function isAmbiguousFix(text: string): boolean {
  if (!text) return true;

  const ambiguousPatterns = [
    /\beither\b.*?\bor\b/i,
    /\bcould\s+(?:also|be)\b/i,
    /\bdepending\s+on\b/i,
    /\bconsider\s+(?:using|rotating|switching|evaluating)\b/i,
    /\balternatively\b/i,
    /\bfor\s+example\b/i,
    /\be\.g\.\b/i,
    /\bsuch\s+as\b/i,
    /\bone\s+option\b/i,
    /\bTODO\b/i,
    /\bTBD\b/i,
    /\bit\s+depends\b/i,
  ];

  return ambiguousPatterns.some((pattern) => pattern.test(text));
}

/**
 * Checks whether a remediation involves multiple files.
 */
export function isMultiFileFix(text: string): boolean {
  if (!text) return false;

  // Detect patterns like "in file.js ... and also in other.js" or multiple distinct file paths
  if (/\b(?:and\s+also\s+in|across\s+multiple\s+files|in\s+both\s+files)\b/i.test(text)) {
    return true;
  }

  const fileMentionRegex = /\b[a-zA-Z0-9_\-\/]+\.(?:ts|js|jsx|tsx|json|ya?ml|tf|py|go|rb|rs)\b/gi;
  const matches = text.match(fileMentionRegex);
  if (matches && new Set(matches.map((m) => m.toLowerCase())).size > 1) {
    return true;
  }

  return false;
}

/**
 * Checks whether a remediation or associated patch spans multiple non-contiguous hunks.
 */
export function isMultiHunkFix(text: string, finding?: ScanFinding | EnrichedScanFinding): boolean {
  const anyFinding = finding as Record<string, unknown> | undefined;
  if (Array.isArray(anyFinding?.hunks) && anyFinding.hunks.length > 1) {
    return true;
  }

  const patchSource =
    typeof anyFinding?.patchDiff === "string"
      ? anyFinding.patchDiff
      : typeof anyFinding?.patch === "string"
        ? anyFinding.patch
        : "";
  if (patchSource) {
    const patchHunks = patchSource.match(/^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/gm);
    if (patchHunks && patchHunks.length > 1) {
      return true;
    }
  }

  if (!text) return false;

  const hunkHeaders = text.match(/^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/gm);
  if (hunkHeaders && hunkHeaders.length > 1) {
    return true;
  }

  const fencedBlocks = text.match(/```[\s\S]*?```/g);
  if (fencedBlocks && fencedBlocks.length > 1) {
    return true;
  }

  return false;
}

/**
 * Extracts added replacement lines when a text block represents a single contiguous unified diff hunk.
 * Returns null if the diff contains multiple hunks or non-contiguous edits inside the hunk.
 */
function extractSingleContiguousDiffHunk(rawText: string): string | null {
  if (!/^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/m.test(rawText)) {
    return null;
  }

  const lines = rawText.replace(/\r\n/g, "\n").split("\n");
  const hunkIndices = lines
    .map((line, idx) => (/^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/.test(line) ? idx : -1))
    .filter((idx) => idx !== -1);

  if (hunkIndices.length !== 1) return null;

  const addedLines: string[] = [];
  let seenEdit = false;
  let exitedEditBlock = false;

  for (let i = hunkIndices[0] + 1; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("+++") || line.startsWith("---")) continue;
    if (line.startsWith("+") || line.startsWith("-")) {
      if (exitedEditBlock) {
        return null;
      }
      seenEdit = true;
      if (line.startsWith("+")) {
        addedLines.push(line.slice(1));
      }
    } else if (seenEdit && line.trim() !== "") {
      exitedEditBlock = true;
    }
  }

  return addedLines.length > 0 ? addedLines.join("\n") : null;
}

/**
 * Extracts a candidate code replacement from finding remediation or fields.
 * Returns null if the fix is multi-file, ambiguous, contains secrets, or exceeds line limits.
 */
export function extractSuggestedReplacement(
  finding: ScanFinding | EnrichedScanFinding,
): string | null {
  // Never include secret values or suggestions for secret findings
  const typeLower = (finding.type || "").toLowerCase();
  if (
    typeLower === "secret" ||
    typeLower.includes("secret") ||
    finding.matchedSignatures?.some((s) => s.toLowerCase().includes("secret"))
  ) {
    return null;
  }

  // Check candidate sources in priority order
  const anyFinding = finding as any;
  const rawCandidate =
    anyFinding.suggestedFix ||
    anyFinding.replacement ||
    anyFinding.oneLineFix ||
    finding.remediation ||
    "";

  if (!rawCandidate || typeof rawCandidate !== "string" || !rawCandidate.trim()) {
    return null;
  }

  // Multi-file or multi-hunk check
  if (isMultiFileFix(rawCandidate) || isMultiHunkFix(rawCandidate, finding)) {
    return null;
  }

  // Ambiguity check on the remediation context
  if (isAmbiguousFix(rawCandidate)) {
    return null;
  }

  let codeBlock: string | null = null;

  // 1. Check for explicit ```suggestion ... ```
  const suggestionMatch = rawCandidate.match(/```suggestion\r?\n([\s\S]*?)\r?\n```/i);
  if (suggestionMatch) {
    codeBlock = suggestionMatch[1];
  } else {
    // 2. Check for fenced code block ```lang\n ... ```
    const codeBlockMatch = rawCandidate.match(/```(?:[a-zA-Z0-9_-]+)?\r?\n([\s\S]*?)\r?\n```/);
    if (codeBlockMatch) {
      const inner = codeBlockMatch[1];
      codeBlock = /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/m.test(inner)
        ? extractSingleContiguousDiffHunk(inner)
        : inner;
    } else if (/^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/m.test(rawCandidate)) {
      // 3. Single contiguous unified diff hunk
      codeBlock = extractSingleContiguousDiffHunk(rawCandidate);
    } else {
      // 4. Raw replacement (if single or few lines without markdown headers/lists)
      const isPlainCode =
        !rawCandidate.includes("###") &&
        !rawCandidate.includes("- ") &&
        !rawCandidate.includes("\n\n");
      if (isPlainCode) {
        codeBlock = rawCandidate.trim();
      }
    }
  }

  if (!codeBlock || !codeBlock.trim()) {
    return null;
  }

  const cleaned = codeBlock.replace(/\r\n/g, "\n").trimEnd();
  const lines = cleaned.split("\n");

  // Only single-line or few-line replacements (1 to 5 lines)
  if (lines.length < 1 || lines.length > 5) {
    return null;
  }

  // Validate no secret values are present in the replacement code
  if (containsSecretValues(cleaned)) {
    return null;
  }

  return cleaned;
}

/**
 * Formats a replacement string inside a GitHub suggested-change code fence.
 */
export function formatSuggestionBlock(replacement: string): string {
  return "```suggestion\n" + replacement + "\n```";
}

/**
 * Formats the body of an inline review comment, incorporating a ```suggestion block
 * when a clean replacement is available.
 */
export function formatInlineCommentBody(
  finding: ScanFinding | EnrichedScanFinding,
  suggestion?: string | null,
): string {
  const badge = severityBadge(finding.severity as any);
  const anyFinding = finding as any;
  const rawTitle = anyFinding.title || finding.type || "Security Finding";
  const title = sanitizeModelCommentMarkdown(maskFindingText(String(rawTitle)))
    .replace(/[`\r\n]/g, "")
    .trim();
  const fingerprint =
    anyFinding.fingerprint || `${finding.fileLocation}:${finding.lineStart}:${title}`;

  let body = `**${badge} · ${title}**\n\n`;
  body += `${SECUREFLOW_INLINE_COMMENT_MARKER}\n${getInlineFindingMarker(fingerprint)}\n\n`;

  if (anyFinding.promptInjectionSuspected) {
    body += `> ⚠️ **AI explanation may be unreliable for this finding — verify manually.** The code snippet associated with this finding triggered prompt-injection heuristics or produced a severity-inconsistent response. Trust the ${badge} badge from the static scanner above the AI narrative.\n\n`;
  }

  const narrative = anyFinding.explanation ?? finding.description;
  if (narrative) {
    const safeNarrative = sanitizeModelCommentMarkdown(maskFindingText(String(narrative)));
    body += `**Explanation:**\n${safeNarrative}\n\n`;
  }

  const policyInfo = resolvePolicyGuidance(finding);
  const helpUrl = anyFinding.helpUrl ? sanitizeHttpsUrl(anyFinding.helpUrl) : policyInfo.helpUrl;
  const guidance = anyFinding.guidance
    ? sanitizeModelCommentMarkdown(maskFindingText(String(anyFinding.guidance)))
    : policyInfo.guidance;
  if (helpUrl) {
    body += `📖 [How to fix](${helpUrl})${guidance ? ` — ${guidance}` : ""}\n\n`;
  }

  if (suggestion) {
    body += `**Suggested Fix:**\n${formatSuggestionBlock(suggestion)}\n\n`;
    if (anyFinding.aiPatchSuggested === true) {
      body += `_AI-generated suggestion. Review it before you commit it; SecureFlow never applies it for you._\n\n`;
    }
  } else if (finding.remediation) {
    const sanitizedRemediation = sanitizeModelCommentMarkdown(maskFindingText(finding.remediation))
      .replace(/```suggestion\r?\n/gi, "```\n")
      .trim();
    body += `**Suggested Fix:**\n${sanitizedRemediation}\n\n`;
  }

  if (finding.remediation && suggestion) {
    const sanitizedRemediation = sanitizeModelCommentMarkdown(maskFindingText(finding.remediation))
      .replace(/```suggestion\r?\n/gi, "```\n")
      .trim();
    body += `<details>\n<summary><b>🛠️ View Remediation Suggestions</b></summary>\n\n${sanitizedRemediation}\n\n</details>`;
  }

  return body.trimEnd();
}

export interface AnchorRange {
  startLine: number;
  endLine: number;
}

/**
 * Resolves a validated single-line or multi-line diff anchor range for a finding,
 * or null if any line in the range falls outside the commentable PR diff.
 */
export function resolveAnchorRange(
  finding: ScanFinding | EnrichedScanFinding,
  commentableLines?: Set<number>,
): AnchorRange | null {
  if (
    typeof finding.lineStart !== "number" ||
    !Number.isInteger(finding.lineStart) ||
    finding.lineStart <= 0 ||
    !commentableLines
  ) {
    return null;
  }

  const startLine = finding.lineStart;
  const rawEnd = finding.lineEnd;
  const endLine =
    typeof rawEnd === "number" && Number.isInteger(rawEnd) && rawEnd >= startLine
      ? rawEnd
      : startLine;

  // Every line in [startLine, endLine] must be present on the new side of the diff
  // for GitHub multi-line review suggestions to succeed.
  for (let line = startLine; line <= endLine; line++) {
    if (!commentableLines.has(line)) {
      return null;
    }
  }

  return { startLine, endLine };
}

/**
 * Resolves the diff anchor line for a finding, or null if outside the PR diff.
 */
export function resolveAnchorLine(
  finding: ScanFinding | EnrichedScanFinding,
  commentableLines?: Set<number>,
): number | null {
  return resolveAnchorRange(finding, commentableLines)?.startLine ?? null;
}

/**
 * Checks whether an inline comment for this finding already exists on the pull request.
 */
export function isDuplicateInlineComment(
  finding: ScanFinding | EnrichedScanFinding,
  anchor: number | AnchorRange,
  existingComments?: Array<{ path?: string; line?: number; start_line?: number; body?: string }>,
): boolean {
  if (!existingComments || existingComments.length === 0) return false;

  const startLine = typeof anchor === "number" ? anchor : anchor.startLine;
  const endLine = typeof anchor === "number" ? anchor : anchor.endLine;

  const anyFinding = finding as any;
  const fallbackType = sanitizeModelCommentMarkdown(maskFindingText(String(finding.type || "")))
    .replace(/[`\r\n]/g, "")
    .trim();
  const fingerprint =
    anyFinding.fingerprint || `${finding.fileLocation}:${finding.lineStart}:${fallbackType}`;
  const findingMarker = getInlineFindingMarker(fingerprint);

  for (const comment of existingComments) {
    if (!comment.body) continue;

    // Exact marker match (most reliable)
    if (comment.body.includes(findingMarker)) {
      return true;
    }

    // Path and line/range match with SecureFlow inline marker
    const matchesLine =
      comment.line === endLine ||
      comment.line === startLine ||
      (comment.start_line !== undefined && comment.start_line === startLine);

    if (
      comment.path === finding.fileLocation &&
      matchesLine &&
      comment.body.includes(SECUREFLOW_INLINE_COMMENT_MARKER)
    ) {
      if (
        (finding.type && comment.body.includes(finding.type)) ||
        (anyFinding.title && comment.body.includes(anyFinding.title)) ||
        (anyFinding.ruleId && comment.body.includes(anyFinding.ruleId))
      ) {
        return true;
      }
    }
  }

  return false;
}

export interface BuildInlineCommentsOptions {
  suggestionsConfig?: SuggestionsConfig;
  maxSuggestions?: number;
  maxInlineComments?: number;
  limit?: number;
  existingComments?: Array<{ path?: string; line?: number; body?: string }>;
}

/**
 * Builds inline review comments from scan findings, applying GitHub suggested changes
 * when enabled, within limits, and strictly on commentable diff lines for CRITICAL and HIGH findings.
 */
export function buildInlineReviewComments(
  findings: (ScanFinding | EnrichedScanFinding)[],
  commentableLinesByFile: Map<string, Set<number>>,
  options: BuildInlineCommentsOptions = {},
): BuildInlineCommentsResult {
  const inlineComments: InlineComment[] = [];
  const summaryFindings: (ScanFinding | EnrichedScanFinding)[] = [];

  const config = options.suggestionsConfig ?? {
    enabled: false,
    maxSuggestions: DEFAULT_MAX_SUGGESTIONS,
    maxInlineComments: DEFAULT_MAX_INLINE_COMMENTS,
  };

  const effectiveSuggestionLimit = options.maxSuggestions ?? config.maxSuggestions;
  const effectiveInlineLimit =
    options.maxInlineComments ??
    options.limit ??
    config.maxInlineComments ??
    DEFAULT_MAX_INLINE_COMMENTS;

  let suggestionsAppliedCount = 0;
  let skippedDuplicatesCount = 0;

  for (const f of findings) {
    const candidateFix = config.enabled ? extractSuggestedReplacement(f) : null;

    // 1. CRITICAL and HIGH severity findings always qualify for inline comments; lower
    // severities qualify when suggestions are enabled and a concrete single-file fix exists.
    const severity = (f.severity || "").toUpperCase();
    const isCriticalOrHigh = severity === "CRITICAL" || severity === "HIGH";
    if (!isCriticalOrHigh && candidateFix === null) {
      summaryFindings.push(f);
      continue;
    }

    // 2. Findings whose line/range is outside the PR diff fall back to summary comment
    const fileLines = commentableLinesByFile.get(f.fileLocation);
    const anchor = resolveAnchorRange(f, fileLines);
    if (anchor === null) {
      summaryFindings.push(f);
      continue;
    }

    // 3. Avoid posting duplicates if already present in PR review comments
    if (isDuplicateInlineComment(f, anchor, options.existingComments)) {
      skippedDuplicatesCount++;
      continue;
    }

    // 4. Cap the number of inline comments through configurable limit, falling back to summary for the rest
    if (inlineComments.length >= effectiveInlineLimit) {
      summaryFindings.push(f);
      continue;
    }

    // 5. Code suggestion replacement extraction if enabled and within per-PR suggestion cap
    let suggestion: string | null = null;
    const canSuggest = config.enabled && suggestionsAppliedCount < effectiveSuggestionLimit;
    if (canSuggest && candidateFix !== null) {
      suggestion = candidateFix;
      suggestionsAppliedCount++;
    }

    const commentBody = formatInlineCommentBody(f, suggestion);
    inlineComments.push({
      path: f.fileLocation,
      line: anchor.endLine,
      ...(anchor.endLine > anchor.startLine
        ? {
            start_line: anchor.startLine,
            start_side: "RIGHT" as const,
            side: "RIGHT" as const,
          }
        : {}),
      body: commentBody,
      hasSuggestion: suggestion !== null,
    });
  }

  return {
    inlineComments,
    summaryFindings,
    suggestionsAppliedCount,
    skippedDuplicatesCount,
  };
}

/**
 * Posts an inline review to GitHub with suggested changes and inline comments,
 * automatically filtering out duplicate comments from previous workflow runs.
 */
export async function postSuggestedChangesReview(
  octokit: any,
  params: {
    owner: string;
    repo: string;
    pullNumber: number;
    commitId?: string;
    comments: InlineComment[];
    body?: string;
    existingComments?: Array<{ path?: string; line?: number; body?: string }>;
    checkDuplicates?: boolean;
  },
): Promise<{
  success: boolean;
  reviewId?: number;
  postedCount?: number;
  skippedDuplicates?: number;
  error?: string;
}> {
  if (!params.comments || params.comments.length === 0) {
    return { success: true, postedCount: 0, skippedDuplicates: 0 };
  }

  if (typeof octokit?.rest?.pulls?.createReview !== "function") {
    return {
      success: false,
      error: "GitHub Pull Requests: write permission (pulls.createReview) is unavailable",
    };
  }

  try {
    let existingReviewComments = params.existingComments;
    if (
      !existingReviewComments &&
      params.checkDuplicates !== false &&
      octokit?.rest?.pulls?.listReviewComments
    ) {
      try {
        const collected: Array<{ path?: string; line?: number; body?: string }> = [];
        const MAX_PAGES = 5;
        for (let page = 1; page <= MAX_PAGES; page++) {
          const response = await octokit.rest.pulls.listReviewComments({
            owner: params.owner,
            repo: params.repo,
            pull_number: params.pullNumber,
            per_page: 100,
            ...(page > 1 ? { page } : {}),
          });
          const batch = Array.isArray(response?.data) ? response.data : [];
          collected.push(...batch);
          if (batch.length < 100) {
            break;
          }
        }
        existingReviewComments = collected;
      } catch (err: any) {
        // If fetching comments fails, proceed with posting
      }
    }

    // Filter out comments that already exist on the PR
    let commentsToPost = params.comments;
    let skippedDuplicates = 0;

    if (existingReviewComments && existingReviewComments.length > 0) {
      commentsToPost = params.comments.filter((c) => {
        const isDupe = existingReviewComments!.some((existing: any) => {
          if (!existing.body) return false;
          // Check for matching finding marker
          const markerMatch = c.body.match(/<!-- secureflow-inline-finding: [^>]+ -->/);
          if (markerMatch && existing.body.includes(markerMatch[0])) {
            return true;
          }
          // Check for path + line/range + inline marker
          const lineMatches =
            existing.line === c.line ||
            (c.start_line !== undefined && existing.line === c.start_line);
          if (
            existing.path === c.path &&
            lineMatches &&
            existing.body.includes(SECUREFLOW_INLINE_COMMENT_MARKER)
          ) {
            return true;
          }
          return false;
        });
        return !isDupe;
      });
      skippedDuplicates = params.comments.length - commentsToPost.length;
    }

    // If all candidate comments are duplicates, skip review creation to avoid noise
    if (commentsToPost.length === 0) {
      return {
        success: true,
        postedCount: 0,
        skippedDuplicates,
      };
    }

    const formattedComments = commentsToPost.map((c) => ({
      path: c.path,
      line: c.line,
      ...(c.start_line && c.start_line < c.line
        ? { start_line: c.start_line, start_side: "RIGHT" as const, side: "RIGHT" as const }
        : {}),
      body: c.body,
    }));

    const response = await octokit.rest.pulls.createReview({
      owner: params.owner,
      repo: params.repo,
      pull_number: params.pullNumber,
      commit_id: params.commitId,
      event: "COMMENT",
      body: params.body || "🛡️ SecureFlow Automated Security Review",
      comments: formattedComments,
    });

    return {
      success: true,
      reviewId: response?.data?.id,
      postedCount: commentsToPost.length,
      skippedDuplicates,
    };
  } catch (err: any) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    return { success: false, error: errorMsg };
  }
}
