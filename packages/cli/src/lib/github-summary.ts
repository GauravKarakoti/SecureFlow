/**
 * GitHub Actions Step Summary Formatter & Writer (#2733).
 *
 * Appends a concise, Markdown-escaped security summary table (severity counts
 * and top findings with masked snippets) to `$GITHUB_STEP_SUMMARY` when running
 * inside GitHub Actions.
 */

import fs from "fs";
import type { FileScanResult } from "../scanner.js";
import type { AiFinding } from "./api-client.js";
import { escapeMarkdownTable, toMarkdownCodeSpan } from "../exporters.js";
import { maskSecrets } from "../secret-masker.js";

export const DEFAULT_MAX_SUMMARY_FINDINGS = 15;
export const MAX_SNIPPET_PREVIEW_CHARS = 90;
export const MAX_GITHUB_STEP_SUMMARY_CHARS = 512_000;

export interface GithubSummaryFindingItem {
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  rule: string;
  filePath: string;
  line?: number;
  snippet: string;
  reason: string;
}

export interface GithubStepSummaryOptions {
  /** Maximum top findings rows to include before truncating with a count. */
  maxFindings?: number;
  /** Maximum total Markdown character length before trimming rows. */
  maxChars?: number;
  /** Whether the scan blocked/failed its threshold check. */
  failed?: boolean;
  /** Optional severity counts override (computed from findings if omitted). */
  severityCounts?: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
}

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

function normalizeSeverityLevel(raw?: string): "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" {
  const upper = (raw || "HIGH").toUpperCase();
  if (upper === "CRITICAL" || upper === "HIGH" || upper === "MEDIUM" || upper === "LOW") {
    return upper;
  }
  if (upper === "INFO") return "INFO";
  return "HIGH";
}

function truncateSingleLine(text: string, maxChars: number): string {
  const singleLine = text
    .replace(/[\r\n]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (singleLine.length <= maxChars) return singleLine;
  return `${singleLine.slice(0, Math.max(1, maxChars - 1))}…`;
}

/**
 * Masks secrets, escapes HTML tags/mentions, and escapes GFM table characters
 * so untrusted findings cannot break summary tables or leak raw credentials.
 */
export function escapeSummaryMarkdownCell(value: string): string {
  const masked = maskSecrets(String(value ?? ""));
  const htmlAndMentionSafe = masked
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/@/g, "&#64;");
  return escapeMarkdownTable(htmlAndMentionSafe)
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/\*/g, "\\*")
    .replace(/_/g, "\\_")
    .replace(/`/g, "\\`");
}

/**
 * Masks secrets in a finding snippet, truncates long lines, and wraps in a
 * safe Markdown inline code span. Never emits unmasked raw snippets.
 */
export function formatMaskedSnippetCell(rawSnippet: string): string {
  const masked = maskSecrets(String(rawSnippet ?? ""));
  const collapsed = truncateSingleLine(masked, MAX_SNIPPET_PREVIEW_CHARS);
  if (!collapsed) return "—";
  return toMarkdownCodeSpan(collapsed);
}

/**
 * Collects, masks, and deterministically sorts all local and AI findings.
 */
export function collectSummaryFindings(
  results: readonly FileScanResult[],
  aiFindings: readonly AiFinding[] = [],
): GithubSummaryFindingItem[] {
  const items: GithubSummaryFindingItem[] = [];

  for (const file of results) {
    for (const v of file.violations ?? []) {
      const severity = normalizeSeverityLevel(v.severity);
      const rule = v.ruleId || (v.custom ? "custom-rule" : "secret-logging");
      items.push({
        severity,
        rule,
        filePath: file.path,
        ...(typeof v.line === "number" ? { line: v.line } : {}),
        snippet: v.text ?? "",
        reason: v.reason ?? "",
      });
    }
  }

  for (const ai of aiFindings) {
    const severity = normalizeSeverityLevel(ai.severity || "LOW");
    items.push({
      severity,
      rule: ai.type || "ai-finding",
      filePath: ai.fileLocation || "unknown",
      ...(typeof ai.lineStart === "number" ? { line: ai.lineStart } : {}),
      snippet: ai.codeSnippet ?? "",
      reason: ai.description ?? "",
    });
  }

  return items.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.filePath.localeCompare(b.filePath);
    if (fileDiff !== 0) return fileDiff;
    return (a.line ?? 0) - (b.line ?? 0);
  });
}

/**
 * Formats a Markdown GitHub Step Summary containing severity counts and
 * top findings (masked, Markdown-escaped, and truncated with an omitted count).
 */
export function formatGithubStepSummary(
  results: readonly FileScanResult[],
  aiFindings: readonly AiFinding[] = [],
  options: GithubStepSummaryOptions = {},
): string {
  const findings = collectSummaryFindings(results, aiFindings);
  const maxFindings = Math.max(1, Math.floor(options.maxFindings ?? DEFAULT_MAX_SUMMARY_FINDINGS));
  const maxChars = Math.max(512, Math.floor(options.maxChars ?? MAX_GITHUB_STEP_SUMMARY_CHARS));

  const counts = options.severityCounts ?? {
    critical: findings.filter((f) => f.severity === "CRITICAL").length,
    high: findings.filter((f) => f.severity === "HIGH").length,
    medium: findings.filter((f) => f.severity === "MEDIUM").length,
    low: findings.filter((f) => f.severity === "LOW").length,
  };
  const totalCount = findings.length;

  const statusLine = options.failed
    ? "❌ **Result:** Blocked by policy threshold"
    : totalCount > 0
      ? "⚠️ **Result:** Findings detected (below blocking threshold)"
      : "✅ **Result:** Passed with no findings";

  const headerLines = [
    "## 🛡️ SecureFlow Security Scan Summary",
    "",
    statusLine,
    "",
    "### Severity Counts",
    "",
    "| Severity | Count |",
    "| --- | ---: |",
    `| CRITICAL | ${counts.critical} |`,
    `| HIGH | ${counts.high} |`,
    `| MEDIUM | ${counts.medium} |`,
    `| LOW | ${counts.low} |`,
    `| **Total** | **${totalCount}** |`,
    "",
  ];

  if (totalCount === 0) {
    headerLines.push("No security findings or secret leaks were detected.");
    return headerLines.join("\n") + "\n";
  }

  const tableHeader = [
    "### Top Findings",
    "",
    "| Severity | Rule | Location | Masked Snippet |",
    "| --- | --- | --- | --- |",
  ];

  const candidateFindings = findings.slice(0, maxFindings);
  const rows: string[] = [];
  let baseLength = [...headerLines, ...tableHeader].join("\n").length + 128;

  for (const item of candidateFindings) {
    const locationRaw = item.line !== undefined ? `${item.filePath}:${item.line}` : item.filePath;
    const line = `| ${item.severity} | ${escapeSummaryMarkdownCell(item.rule)} | ${escapeSummaryMarkdownCell(locationRaw)} | ${formatMaskedSnippetCell(item.snippet || item.reason)} |`;
    if (baseLength + line.length + 1 > maxChars && rows.length > 0) {
      break;
    }
    rows.push(line);
    baseLength += line.length + 1;
  }

  const lines = [...headerLines, ...tableHeader, ...rows];
  const omittedCount = totalCount - rows.length;
  if (omittedCount > 0) {
    lines.push("");
    lines.push(
      `> Showing top **${rows.length}** of **${totalCount}** findings (**${omittedCount}** omitted).`,
    );
  }

  return lines.join("\n") + "\n";
}

/**
 * Resolves `$GITHUB_STEP_SUMMARY` path, returning `null` when absent or blank.
 */
export function resolveGithubStepSummaryPath(
  env: Record<string, string | undefined> = process.env,
): string | null {
  const raw = env.GITHUB_STEP_SUMMARY;
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Appends the formatted Markdown summary to `$GITHUB_STEP_SUMMARY` if set.
 * Returns `true` when written, `false` when skipped or on non-fatal write error.
 */
export function writeGithubStepSummary(
  results: readonly FileScanResult[],
  aiFindings: readonly AiFinding[] = [],
  options: GithubStepSummaryOptions & {
    env?: Record<string, string | undefined>;
    dryRun?: boolean;
  } = {},
): boolean {
  if (options.dryRun) return false;

  const summaryPath = resolveGithubStepSummaryPath(options.env ?? process.env);
  if (!summaryPath) return false;

  const markdown = formatGithubStepSummary(results, aiFindings, options);
  try {
    fs.appendFileSync(summaryPath, `\n${markdown}`, "utf-8");
    return true;
  } catch (err) {
    console.warn(
      `⚠️  [SecureFlow] Could not write GitHub step summary: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
    return false;
  }
}
