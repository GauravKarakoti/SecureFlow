import { checkRunConclusion } from "./scan-persistence";
import {
  normalizeSeverity,
  parseSeverity,
  SEVERITY_ORDER,
  severityBadge,
  storedSeverityRank,
  type Severity,
} from "@/lib/severity";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { maskAnnotationText } from "@/lib/github/check-annotation-batcher";
import { extractGitHubRetryAfterMs, isGitHubApiRateLimitError } from "@/lib/github/throttling";
import { isShadowFinding } from "@/lib/policies/enforcement-mode";
import { getActiveTraceContext } from "@/lib/tracing";
import {
  compareFindingsByRisk,
  formatRiskSignalsSummary,
  type RiskAssessableFinding,
  type RiskSignalContribution,
} from "./finding-risk-score";

/** Branch protection matches on this exact name. Do not rename. */
import { chunkCheckRunAnnotations, clampAnnotationLineRange } from "./check-run-batcher";

export { chunkCheckRunAnnotations, clampAnnotationLineRange };

export const SCAN_CHECK_NAME = "SecureFlow Scan";

/** GitHub Checks API limits output.annotations to 50 items per API call. */
export const ANNOTATION_BATCH_SIZE = 50;

/** GitHub Checks API limits output.summary / text to 65,535 characters. */
export const MAX_CHECK_RUN_SUMMARY_CHARS = 65_535;

/** GitHub Checks API limit for output.title. */
export const MAX_CHECK_RUN_TITLE_CHARS = 255;

export type AnnotationLevel = "notice" | "warning" | "failure";

export interface CheckAnnotation {
  path: string;
  start_line: number;
  end_line: number;
  start_column?: number;
  end_column?: number;
  annotation_level: AnnotationLevel;
  message: string;
  title?: string;
  raw_details?: string;
}

export type ChecksClient = {
  rest: {
    checks: {
      create: (params: Record<string, unknown>) => Promise<unknown>;
      update?: (params: Record<string, unknown>) => Promise<unknown>;
    };
  };
};

export type DiffLinesByFile =
  ReadonlyMap<string, ReadonlySet<number>> | Readonly<Record<string, ReadonlySet<number>>>;

export interface CheckRunDetailsTarget {
  detailsUrl?: string | null;
  scanResultId?: string | null;
  pullRequestId?: string | null;
  repositoryId?: string | null;
  baseUrl?: string | null;
  /** Active OpenTelemetry trace ID surfaced to operators in Check Run details (#3208). */
  traceId?: string | null;
}

/**
 * Resolves the configured dashboard base URL (e.g. `NEXT_PUBLIC_APP_URL`) safely.
 * Returns undefined when missing/invalid and strips any credentials, query string, or hash
 * so secrets can never leak into GitHub Check Run URLs (#2720).
 */
export function resolveDashboardBaseUrl(rawBaseUrl?: string | null): string | undefined {
  const candidate = (
    rawBaseUrl !== undefined ? (rawBaseUrl ?? "") : (process.env.NEXT_PUBLIC_APP_URL ?? "")
  ).trim();
  if (!candidate) return undefined;

  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return undefined;
    }
    parsed.username = "";
    parsed.password = "";
    parsed.search = "";
    parsed.hash = "";
    const pathname = parsed.pathname.replace(/\/+$/, "");
    return `${parsed.origin}${pathname}`;
  } catch {
    return undefined;
  }
}

/**
 * Builds the dashboard details URL for a Check Run (#2720):
 * - `/dashboard/scans/<scanResultId>` when a persisted scan ID exists
 * - `/dashboard/pull-requests/<pullRequestId>` when a PR record ID exists
 * - `/dashboard/repositories/<repositoryId>` when only repository ID exists
 * - `/dashboard` as fallback when base URL is configured
 * Returns undefined without throwing when no valid base URL is configured.
 */
export function buildCheckRunDetailsUrl(target?: CheckRunDetailsTarget | null): string | undefined {
  if (target?.detailsUrl) {
    const explicit = target.detailsUrl.trim();
    if (explicit) {
      try {
        const parsed = new URL(explicit);
        if (parsed.protocol === "http:" || parsed.protocol === "https:") {
          parsed.username = "";
          parsed.password = "";
          parsed.search = "";
          parsed.hash = "";
          return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "") || "/"}`;
        }
      } catch {
        // Ignore invalid explicit detailsUrl
      }
    }
  }

  const baseUrl = resolveDashboardBaseUrl(target?.baseUrl);
  if (!baseUrl) return undefined;

  const scanId = typeof target?.scanResultId === "string" ? target.scanResultId.trim() : "";
  if (scanId) {
    return `${baseUrl}/dashboard/scans/${encodeURIComponent(scanId)}`;
  }

  const prId = typeof target?.pullRequestId === "string" ? target.pullRequestId.trim() : "";
  if (prId) {
    return `${baseUrl}/dashboard/pull-requests/${encodeURIComponent(prId)}`;
  }

  const repoId = typeof target?.repositoryId === "string" ? target.repositoryId.trim() : "";
  if (repoId) {
    return `${baseUrl}/dashboard/repositories/${encodeURIComponent(repoId)}`;
  }

  return `${baseUrl}/dashboard`;
}

const CHECK_RUN_DETAILS_FOOTER_LABEL = "View full scan details in SecureFlow Dashboard";

function sanitizeCheckTraceId(traceId?: string | null): string | undefined {
  const candidate = (
    traceId !== undefined ? (traceId ?? "") : (getActiveTraceContext().traceId ?? "")
  ).trim();
  if (!candidate) return undefined;
  if (!/^[A-Za-z0-9_-]{8,64}$/.test(candidate)) return undefined;
  if (/^0+$/.test(candidate)) return undefined;
  return candidate;
}

/**
 * Appends a markdown footer linking to the dashboard scan details page and surfacing
 * the active OpenTelemetry `traceId` for operators while respecting
 * `MAX_CHECK_RUN_SUMMARY_CHARS` (#2720, #3208). Returns summary unchanged when both
 * `detailsUrl` and `traceId` are absent.
 */
export function appendCheckRunDetailsFooter(
  summary: string,
  detailsUrl?: string,
  maxChars: number = MAX_CHECK_RUN_SUMMARY_CHARS,
  traceId?: string | null,
): string {
  const safeTraceId = sanitizeCheckTraceId(traceId);
  const parts: string[] = [];
  if (detailsUrl && !summary.includes(detailsUrl)) {
    parts.push(`🔗 [${CHECK_RUN_DETAILS_FOOTER_LABEL}](${detailsUrl})`);
  }
  if (safeTraceId && !summary.includes(safeTraceId)) {
    parts.push(`🔍 Trace ID: \`${safeTraceId}\``);
  }
  if (parts.length === 0) {
    return truncateCheckText(summary, maxChars);
  }

  const footer = `\n\n---\n${parts.join(" · ")}`;
  if (footer.length >= maxChars) {
    return truncateCheckText(summary, maxChars);
  }
  const bodyLimit = Math.max(0, maxChars - footer.length);
  const body = truncateCheckText(summary, bodyLimit);
  return body + footer;
}

export interface CheckRunActionDescriptor {
  label: string;
  description: string;
  identifier: string;
}

export interface ScanCheckParams extends CheckRunDetailsTarget {
  owner: string;
  repo: string;
  headSha: string;
  /** Optional custom Check Run name (used for monorepo per-package checks). Defaults to `SCAN_CHECK_NAME`. */
  checkName?: string;
  decision: unknown;
  findingsCount: number;
  fileCount: number;
  notice?: string;
  findings?: readonly unknown[] | null;
  commentableLinesByFile?: DiffLinesByFile;
  checkRunId?: number;
  emptyReason?: string;
  isPartial?: boolean;
  unscannedFiles?: Array<{ filename: string; reason: string }> | string[];
  conclusion?: "success" | "action_required" | "failure" | "neutral" | "skipped";
  isOverridden?: boolean;
  overrideReason?: string;
  overrideActor?: string;
  /** Interactive GitHub Check Run action buttons gated by repository permissions (#3273). */
  actions?: readonly CheckRunActionDescriptor[];
  /** Whether to include decorative severity emoji alongside text severity labels (default: true). */
  includeEmoji?: boolean;
  /** Optional expression-based gate evaluation explanation (#3261). */
  gateExplanation?: string;
}

/**
 * Maps finding severity to GitHub Check Run annotation level:
 *  - CRITICAL, HIGH -> failure
 *  - MEDIUM -> warning
 *  - LOW, INFO, NONE -> notice
 */
export function mapSeverityToAnnotationLevel(severity: unknown): AnnotationLevel {
  const parsed = parseSeverity(severity);
  switch (parsed) {
    case "CRITICAL":
    case "HIGH":
      return "failure";
    case "MEDIUM":
      return "warning";
    case "LOW":
    case "NONE":
      return "notice";
    default:
      return "warning";
  }
}

function parsePositiveInteger(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    const int = Math.floor(value);
    return int >= 1 ? int : null;
  }
  if (typeof value === "string" && /^\d+$/.test(value.trim())) {
    const int = parseInt(value.trim(), 10);
    return int >= 1 ? int : null;
  }
  return null;
}

function normalizePath(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const cleaned = raw.replace(/\\/g, "/").replace(/^\.\//, "").replace(/^\/+/, "").trim();
  return cleaned.length > 0 ? cleaned : null;
}

function lookupDiffLines(
  filePath: string,
  diffLinesByFile?: DiffLinesByFile,
): ReadonlySet<number> | undefined | null {
  if (!diffLinesByFile) return undefined;

  if (diffLinesByFile instanceof Map) {
    const direct = diffLinesByFile.get(filePath);
    if (direct) return direct;
    for (const [k, v] of diffLinesByFile.entries()) {
      if (normalizePath(k) === filePath) return v;
    }
    return null;
  }

  const record = diffLinesByFile as Readonly<Record<string, ReadonlySet<number>>>;
  if (Object.prototype.hasOwnProperty.call(record, filePath)) {
    return record[filePath];
  }
  for (const [k, v] of Object.entries(record)) {
    if (normalizePath(k) === filePath) return v;
  }
  return null;
}

/**
 * Maps a single scanner finding to a GitHub Check Run annotation.
 * Returns null if the finding lacks valid file/line info or falls outside
 * `diffLinesByFile` when diff line bounds are provided.
 * Any secrets in the description or code snippet are masked.
 */
export function findingToAnnotation(
  finding: unknown,
  diffLinesByFile?: DiffLinesByFile,
): CheckAnnotation | null {
  if (!finding || typeof finding !== "object") return null;

  const f = finding as Record<string, unknown>;

  const path = normalizePath(f.fileLocation ?? f.path ?? f.file ?? f.filename);
  if (!path) return null;

  const rawStart = f.lineStart ?? f.startLine ?? f.start_line ?? f.line;
  const startLine = parsePositiveInteger(rawStart);
  if (startLine === null) return null;

  const rawEnd = f.lineEnd ?? f.endLine ?? f.end_line;
  const parsedEnd = parsePositiveInteger(rawEnd);
  let endLine = parsedEnd !== null && parsedEnd >= startLine ? parsedEnd : startLine;

  const diffLines = lookupDiffLines(path, diffLinesByFile);
  if (diffLines !== undefined) {
    if (!diffLines || !diffLines.has(startLine)) {
      return null;
    }
    if (endLine > startLine && !diffLines.has(endLine)) {
      // Clamp multi-line range end inside the diff hunk so every annotated line is diff-backed.
      let clampedEnd = startLine;
      for (let line = endLine; line >= startLine; line--) {
        if (diffLines.has(line)) {
          clampedEnd = line;
          break;
        }
      }
      endLine = clampedEnd;
    }
  }

  const shadow = isShadowFinding(f);
  const shadowPolicy =
    typeof f.shadowPolicyName === "string" && f.shadowPolicyName.trim()
      ? maskFindingText(f.shadowPolicyName.trim())
      : undefined;
  const level = shadow ? "notice" : mapSeverityToAnnotationLevel(f.severity);

  const rawSnippet =
    typeof f.codeSnippet === "string"
      ? f.codeSnippet
      : typeof f.snippet === "string"
        ? f.snippet
        : "";
  const maskedSnippet = rawSnippet ? maskFindingText(rawSnippet) : "";

  const rawDesc =
    typeof f.description === "string"
      ? f.description
      : typeof f.message === "string"
        ? f.message
        : typeof f.explanation === "string"
          ? f.explanation
          : "";
  const maskedDesc = rawDesc ? maskFindingText(rawDesc) : "";

  const rawScore = f.riskScore;
  const riskLine =
    typeof rawScore === "number" && Number.isFinite(rawScore)
      ? `Risk Score: ${Math.round(rawScore)}/100${
          Array.isArray(f.riskSignals) && f.riskSignals.length > 0
            ? ` (${formatRiskSignalsSummary(f.riskSignals as readonly RiskSignalContribution[], true)})`
            : ""
        }`
      : "";

  const messageParts = [
    ...(shadow
      ? [`[SHADOW${shadowPolicy ? ` (${shadowPolicy})` : ""}] Non-blocking policy observation.`]
      : []),
    ...(riskLine ? [riskLine] : []),
    maskedDesc,
    maskedSnippet,
  ].filter(Boolean);
  const message =
    messageParts.length > 0
      ? messageParts.join("\n\n")
      : `${f.type ? maskFindingText(String(f.type)) : "Security"} finding identified.`;

  const annotation: CheckAnnotation = {
    path,
    start_line: startLine,
    end_line: endLine,
    annotation_level: level,
    message,
  };

  const titleRaw = f.type ?? f.title;
  if (typeof titleRaw === "string" && titleRaw.trim()) {
    const cleanTitle = maskFindingText(titleRaw.trim());
    annotation.title = shadow ? `[SHADOW] ${cleanTitle}` : cleanTitle;
  } else if (shadow) {
    annotation.title = "[SHADOW] Policy observation";
  }

  if (maskedSnippet) {
    annotation.raw_details = maskedSnippet;
  }

  return annotation;
}

export interface BuildCheckAnnotationsOptions {
  commentableLinesByFile?: DiffLinesByFile;
}

interface PartitionedAnnotations {
  annotations: CheckAnnotation[];
  annotatedFindings: unknown[];
  unannotated: unknown[];
}

function partitionCheckAnnotations(
  findings?: readonly unknown[] | null,
  options?: BuildCheckAnnotationsOptions,
): PartitionedAnnotations {
  if (!Array.isArray(findings)) return { annotations: [], annotatedFindings: [], unannotated: [] };

  const annotatedEntries: Array<{
    annotation: CheckAnnotation;
    finding: unknown;
    rank: number;
    index: number;
  }> = [];
  const unannotatedEntries: Array<{ finding: unknown; rank: number; index: number }> = [];

  for (let i = 0; i < findings.length; i++) {
    const finding = findings[i];
    const rank = storedSeverityRank((finding as Record<string, unknown> | null)?.severity);
    const annotation = findingToAnnotation(finding, options?.commentableLinesByFile);
    if (annotation) {
      annotatedEntries.push({ annotation, finding, rank, index: i });
    } else {
      unannotatedEntries.push({ finding, rank, index: i });
    }
  }

  const hasRiskScores = findings.some(
    (item) =>
      typeof (item as { riskScore?: unknown } | null)?.riskScore === "number" &&
      Number.isFinite((item as { riskScore?: number }).riskScore),
  );

  const compareEntries = (
    a: { finding: unknown; rank: number; index: number },
    b: { finding: unknown; rank: number; index: number },
  ): number => {
    if (hasRiskScores) {
      const riskDiff = compareFindingsByRisk(
        (a.finding ?? {}) as RiskAssessableFinding,
        (b.finding ?? {}) as RiskAssessableFinding,
      );
      if (riskDiff !== 0) return riskDiff;
    }
    return a.rank - b.rank || a.index - b.index;
  };

  annotatedEntries.sort(compareEntries);
  unannotatedEntries.sort(compareEntries);

  return {
    annotations: annotatedEntries.map((e) => e.annotation),
    annotatedFindings: annotatedEntries.map((e) => e.finding),
    unannotated: unannotatedEntries.map((e) => e.finding),
  };
}

const MAX_SUMMARY_FINDING_DESC_CHARS = 200;

function extractSummaryFindingParts(finding: unknown): {
  severity: Severity;
  label: string;
  location: string;
  clippedDesc: string;
  riskTag: string;
} {
  if (!finding || typeof finding !== "object") {
    return {
      severity: "MEDIUM",
      label: "Security finding",
      location: "",
      clippedDesc: "missing file/line information",
      riskTag: "",
    };
  }

  const f = finding as Record<string, unknown>;
  const severity = normalizeSeverity(f.severity, "MEDIUM");
  const titleRaw = f.type ?? f.title;
  const label =
    typeof titleRaw === "string" && titleRaw.trim()
      ? maskAnnotationText(titleRaw.trim())
      : "Security Finding";

  const path = normalizePath(f.fileLocation ?? f.path ?? f.file ?? f.filename);
  const rawStart = f.lineStart ?? f.startLine ?? f.start_line ?? f.line;
  const line = parsePositiveInteger(rawStart);
  const location = path ? ` (\`${path}${line !== null ? `:${line}` : ""}\`)` : "";

  const rawDesc =
    typeof f.description === "string"
      ? f.description
      : typeof f.message === "string"
        ? f.message
        : typeof f.explanation === "string"
          ? f.explanation
          : "";
  const maskedDesc = rawDesc ? maskAnnotationText(rawDesc).replace(/\s+/g, " ").trim() : "";
  const clippedDesc =
    maskedDesc.length > MAX_SUMMARY_FINDING_DESC_CHARS
      ? `${maskedDesc.slice(0, MAX_SUMMARY_FINDING_DESC_CHARS - 1)}…`
      : maskedDesc;

  let riskTag = "";
  if (typeof f.riskScore === "number" && Number.isFinite(f.riskScore)) {
    const summary = Array.isArray(f.riskSignals)
      ? formatRiskSignalsSummary(f.riskSignals as readonly RiskSignalContribution[], false)
      : "";
    riskTag = ` | Risk ${Math.round(f.riskScore)}/100${summary ? ` (${summary})` : ""}`;
  }

  return { severity, label, location, clippedDesc, riskTag };
}

function formatAnnotatedFindingSummaryLine(finding: unknown, includeEmoji: boolean): string {
  const { severity, label, location, clippedDesc, riskTag } = extractSummaryFindingParts(finding);
  const shadowTag = isShadowFinding(finding) ? " `[SHADOW]`" : "";
  return `- ${severityBadge(severity, { includeEmoji })}${shadowTag}${riskTag} | **${label}**${location}${clippedDesc ? `: ${clippedDesc}` : ""}\n`;
}

function formatUnannotatedFindingLine(finding: unknown): string {
  if (!finding || typeof finding !== "object") {
    return "- **[MEDIUM]** Security finding (missing file/line information)\n";
  }
  const { severity, label, location, clippedDesc, riskTag } = extractSummaryFindingParts(finding);
  const shadowTag = isShadowFinding(finding) ? " `[SHADOW]`" : "";
  return `- **[${severity}]**${shadowTag}${riskTag} ${label}${location}${clippedDesc ? `: ${clippedDesc}` : ""}\n`;
}

/**
 * Converts findings to Check Run annotations filtered by optional diff line bounds
 * and ordered highest severity first (CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO/NONE).
 */
export function buildCheckAnnotations(
  findings?: readonly unknown[] | null,
  options?: BuildCheckAnnotationsOptions,
): CheckAnnotation[] {
  return partitionCheckAnnotations(findings, options).annotations;
}

export function chunkArray<T>(items: readonly T[], chunkSize: number): T[][] {
  if (chunkSize <= 0) return [items.slice()];
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += chunkSize) {
    chunks.push(items.slice(i, i + chunkSize));
  }
  return chunks;
}

function truncateCheckText(
  text: string,
  maxChars: number,
  suffix = "\n\n*(truncated to GitHub Checks API limit)*",
): string {
  if (text.length <= maxChars) return text;
  const keep = Math.max(0, maxChars - suffix.length);
  return text.slice(0, keep) + suffix;
}

export interface BuiltCheckRunPayload {
  conclusion: "success" | "action_required" | "failure" | "neutral" | "skipped";
  title: string;
  summary: string;
  detailsUrl?: string;
  annotationBatches: CheckAnnotation[][];
  unannotatedCount: number;
}

/**
 * Pure builder for the main scan check-run payload (#2140).
 * Ensures secrets in notices/reasons/snippets are masked and output lengths
 * respect GitHub Checks API limits.
 */
export function buildScanCheckRunOutput(
  p: Omit<ScanCheckParams, "owner" | "repo" | "headSha" | "checkRunId">,
): BuiltCheckRunPayload {
  const isZeroScan = p.fileCount === 0 || !!p.emptyReason;
  const hasUnscanned = Array.isArray(p.unscannedFiles) && p.unscannedFiles.length > 0;
  const isPartial = p.isPartial === true || hasUnscanned;
  const emptyReason = maskFindingText(p.emptyReason || "no changed files");
  const safeNotice = p.notice ? maskFindingText(p.notice) : undefined;
  const safeOverrideReason = p.overrideReason ? maskFindingText(p.overrideReason) : undefined;
  const safeGateExplanation = p.gateExplanation ? maskFindingText(p.gateExplanation) : undefined;

  const { annotations, annotatedFindings, unannotated } = partitionCheckAnnotations(p.findings, {
    commentableLinesByFile: p.commentableLinesByFile,
  });
  const unannotatedCount = unannotated.length;
  const includeEmoji = p.includeEmoji !== false;
  const chunked = chunkCheckRunAnnotations(annotations, {
    batchSize: ANNOTATION_BATCH_SIZE,
  });
  const annotationBatches = chunked.batches as CheckAnnotation[][];

  let summary = isZeroScan
    ? `Nothing to scan: ${emptyReason}.` + (safeNotice ? `\n\n${safeNotice}` : "")
    : `SecureFlow detected ${p.findingsCount} potential security issues across ${p.fileCount} analyzed file(s).` +
      (safeNotice ? `\n\n${safeNotice}` : "");

  if (safeGateExplanation) {
    summary += `\n\n### Gate Evaluation\n${safeGateExplanation}`;
  }

  if (!isZeroScan && Array.isArray(p.findings) && p.findings.length > 0) {
    const severityCounts: Record<Severity, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      NONE: 0,
    };
    for (const item of p.findings) {
      const fObj = item && typeof item === "object" ? (item as Record<string, unknown>) : null;
      const sev = normalizeSeverity(fObj?.severity, "MEDIUM");
      severityCounts[sev] += 1;
    }
    const present = SEVERITY_ORDER.filter((level) => severityCounts[level] > 0);
    if (present.length > 0) {
      const breakdown = present
        .map((level) => `${severityBadge(level, { includeEmoji })} (${severityCounts[level]})`)
        .join(" | ");
      summary += `\n\n**Severity breakdown:** ${breakdown}`;
    }

    if (annotatedFindings.length > 0) {
      summary += `\n\n### Findings Summary (${annotatedFindings.length})\n`;
      const reserveForOverflow = 128;
      for (let i = 0; i < annotatedFindings.length; i++) {
        const line = formatAnnotatedFindingSummaryLine(annotatedFindings[i], includeEmoji);
        if (summary.length + line.length + reserveForOverflow > MAX_CHECK_RUN_SUMMARY_CHARS) {
          const remaining = annotatedFindings.length - i;
          summary += `- *...and ${remaining} more finding(s)*\n`;
          break;
        }
        summary += line;
      }
    }
  }

  if (unannotatedCount > 0) {
    summary += `\n\nℹ️ ${unannotatedCount} finding(s) could not be annotated inline (missing file/line information or outside the PR diff):\n`;
    const reserveForOverflow = 128;
    for (let i = 0; i < unannotated.length; i++) {
      const line = formatUnannotatedFindingLine(unannotated[i]);
      if (summary.length + line.length + reserveForOverflow > MAX_CHECK_RUN_SUMMARY_CHARS) {
        const remaining = unannotated.length - i;
        summary += `- *...and ${remaining} more finding(s)*\n`;
        break;
      }
      summary += line;
    }
  }

  if (isPartial && p.unscannedFiles && p.unscannedFiles.length > 0) {
    const partialSep = summary.endsWith("\n") ? "\n" : "\n\n";
    summary += `${partialSep}### ⚠️ Partial Scan — Unscanned Files (${p.unscannedFiles.length})\n`;
    summary += `The scan time budget was reached or files were skipped. The following file(s) were not scanned:\n`;
    const reserveForOverflow = 128;
    for (let i = 0; i < p.unscannedFiles.length; i++) {
      const f = p.unscannedFiles[i];
      const name = typeof f === "string" ? f : f.filename;
      const reason =
        typeof f === "string" ? "scan timeout budget exceeded" : maskFindingText(f.reason);
      const line = `- \`${name}\`: ${reason}\n`;
      if (summary.length + line.length + reserveForOverflow > MAX_CHECK_RUN_SUMMARY_CHARS) {
        const remaining = p.unscannedFiles.length - i;
        summary += `- *...and ${remaining} more unscanned file(s)*\n`;
        break;
      }
      summary += line;
    }
  } else if (isPartial && (!safeNotice || !/partial\s+scan/i.test(safeNotice))) {
    const partialSep = summary.endsWith("\n") ? "\n" : "\n\n";
    summary += `${partialSep}### ⚠️ Partial Scan\nSome changed files could not be scanned; findings above reflect only the retrieved subset.\n`;
  }

  const rawTitle = p.isOverridden
    ? `Policy Decision: OVERRIDDEN (Passed with override: ${safeOverrideReason || "Approved"})`
    : isPartial
      ? `Policy Decision: PARTIAL (${p.findingsCount} issues in ${p.fileCount} analyzed files)`
      : isZeroScan
        ? "Nothing to scan"
        : `Policy Decision: ${String(p.decision)}`;

  if (p.isOverridden) {
    const overrideBanner = `> ⚠️ **OVERRIDDEN**: This check passed via emergency break-glass override.\n> **Authorized by:** @${p.overrideActor || "authorized-user"}\n> **Reason:** ${safeOverrideReason || "Emergency release override"}\n\n`;
    summary = overrideBanner + summary;
  }

  const conclusion =
    p.conclusion ?? (isZeroScan || isPartial ? "neutral" : checkRunConclusion(p.decision));
  const detailsUrl = buildCheckRunDetailsUrl(p);

  return {
    conclusion,
    title: truncateCheckText(rawTitle, MAX_CHECK_RUN_TITLE_CHARS, "…"),
    summary: appendCheckRunDetailsFooter(
      summary,
      detailsUrl,
      MAX_CHECK_RUN_SUMMARY_CHARS,
      p.traceId,
    ),
    ...(detailsUrl ? { detailsUrl } : {}),
    annotationBatches,
    unannotatedCount,
  };
}

export function buildErrorCheckRunOutput(
  reason: string,
  target?: CheckRunDetailsTarget | null,
): {
  conclusion: "failure";
  title: string;
  summary: string;
  detailsUrl?: string;
} {
  const safeReason = maskFindingText(reason);
  const detailsUrl = buildCheckRunDetailsUrl(target);
  return {
    conclusion: "failure",
    title: "Scan could not complete",
    summary: appendCheckRunDetailsFooter(
      `SecureFlow could not finish scanning this PR, so it cannot be treated as safe to merge.\n\nReason: ${safeReason}`,
      detailsUrl,
      MAX_CHECK_RUN_SUMMARY_CHARS,
      target?.traceId,
    ),
    ...(detailsUrl ? { detailsUrl } : {}),
  };
}

export function buildCancelledCheckRunOutput(
  options?: {
    reason?: string;
    conclusion?: "neutral" | "cancelled";
  } & CheckRunDetailsTarget,
): {
  conclusion: "neutral" | "cancelled";
  title: string;
  summary: string;
  detailsUrl?: string;
} {
  const conclusion = options?.conclusion ?? "neutral";
  const reason = maskFindingText(
    options?.reason ??
      "The scan worker was terminated (e.g. during deployment, autoscaling, or node drain) before the scan could complete. The scan has been re-queued.",
  );
  const detailsUrl = buildCheckRunDetailsUrl(options);
  return {
    conclusion,
    title: "Scan Interrupted",
    summary: appendCheckRunDetailsFooter(
      `SecureFlow could not complete the scan because the worker container was stopped.\n\n${reason}`,
      detailsUrl,
      MAX_CHECK_RUN_SUMMARY_CHARS,
      options?.traceId,
    ),
    ...(detailsUrl ? { detailsUrl } : {}),
  };
}

export function buildSkippedCheckRunOutput(
  reason: string,
  target?: CheckRunDetailsTarget | null,
): {
  conclusion: "neutral";
  title: string;
  summary: string;
  detailsUrl?: string;
} {
  const detailsUrl = buildCheckRunDetailsUrl(target);
  return {
    conclusion: "neutral",
    title: "SecureFlow — Scan Skipped",
    summary: appendCheckRunDetailsFooter(
      maskFindingText(reason),
      detailsUrl,
      MAX_CHECK_RUN_SUMMARY_CHARS,
      target?.traceId,
    ),
    ...(detailsUrl ? { detailsUrl } : {}),
  };
}

export type ScanStage = "queued" | "fetching_diff" | "analyzing" | "finalizing";

export function buildQueuedCheckRunOutput(
  summary?: string,
  target?: CheckRunDetailsTarget | null,
): {
  title: string;
  summary: string;
  detailsUrl?: string;
} {
  const detailsUrl = buildCheckRunDetailsUrl(target);
  return {
    title: "Scan queued",
    summary: appendCheckRunDetailsFooter(
      maskFindingText(
        summary ??
          "SecureFlow has queued this pull request and will begin security scanning shortly.",
      ),
      detailsUrl,
      MAX_CHECK_RUN_SUMMARY_CHARS,
      target?.traceId,
    ),
    ...(detailsUrl ? { detailsUrl } : {}),
  };
}

export function buildInProgressCheckRunOutput(
  stage: Exclude<ScanStage, "queued"> = "analyzing",
  options?: { filesCount?: number; title?: string; summary?: string } & CheckRunDetailsTarget,
): {
  title: string;
  summary: string;
  detailsUrl?: string;
} {
  let defaultTitle = "Security scan in progress";
  let defaultSummary = "Evaluating code changes for security issues...";

  if (stage === "fetching_diff") {
    defaultTitle = "Fetching PR diff";
    defaultSummary = "Loading security policies and fetching changed files from GitHub...";
  } else if (stage === "analyzing") {
    defaultTitle =
      typeof options?.filesCount === "number"
        ? `Analyzing ${options.filesCount} changed file(s)`
        : "Analyzing changed files";
    defaultSummary =
      typeof options?.filesCount === "number"
        ? `Running security policies and AI analysis across ${options.filesCount} changed file(s)...`
        : "Running security policies and AI analysis...";
  } else if (stage === "finalizing") {
    defaultTitle = "Finalizing scan results";
    defaultSummary = "Recording findings and preparing final security report...";
  }

  const detailsUrl = buildCheckRunDetailsUrl(options);

  return {
    title: truncateCheckText(
      maskFindingText(options?.title ?? defaultTitle),
      MAX_CHECK_RUN_TITLE_CHARS,
      "…",
    ),
    summary: appendCheckRunDetailsFooter(
      maskFindingText(options?.summary ?? defaultSummary),
      detailsUrl,
      MAX_CHECK_RUN_SUMMARY_CHARS,
      options?.traceId,
    ),
    ...(detailsUrl ? { detailsUrl } : {}),
  };
}

export function buildTimeoutCheckRunOutput(
  reason?: string,
  target?: CheckRunDetailsTarget | null,
): {
  conclusion: "timed_out";
  title: string;
  summary: string;
  detailsUrl?: string;
} {
  const safeReason = maskFindingText(
    reason || "The security scan exceeded the allowed execution time budget.",
  );
  const detailsUrl = buildCheckRunDetailsUrl(target);
  return {
    conclusion: "timed_out",
    title: "Scan timed out",
    summary: appendCheckRunDetailsFooter(
      `SecureFlow timed out before completing the scan, so this PR cannot be treated as safe to merge.\n\nReason: ${safeReason}`,
      detailsUrl,
      MAX_CHECK_RUN_SUMMARY_CHARS,
      target?.traceId,
    ),
    ...(detailsUrl ? { detailsUrl } : {}),
  };
}

export function isTimeoutCheckRunError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const e = err as { name?: string; message?: string; code?: string };
  if (e.name === "TimeoutError" || e.name === "AbortError" || e.name === "ScanTimeoutError") {
    return true;
  }
  if (e.code === "ETIMEDOUT") return true;
  const msg = String(e.message || "");
  return /\btimed?\s*out\b|\btimeout\b|ETIMEDOUT/i.test(msg);
}

function extractCheckRunId(result: unknown, fallbackId?: number): number | undefined {
  const raw =
    (result as { data?: { id?: unknown }; id?: unknown } | undefined)?.data?.id ??
    (result as { id?: unknown } | undefined)?.id;
  if (typeof raw === "number" && Number.isFinite(raw)) return raw;
  if (typeof raw === "string" && /^\d+$/.test(raw)) return Number(raw);
  return fallbackId;
}

function parseRemainingRateLimit(result: unknown): {
  remaining: number | null;
  retryAfterMs: number | null;
} {
  const headers = (result as { headers?: Record<string, unknown> } | undefined)?.headers;
  if (!headers || typeof headers !== "object") {
    return { remaining: null, retryAfterMs: null };
  }
  const remRaw = headers["x-ratelimit-remaining"];
  const remaining =
    remRaw !== undefined && remRaw !== null && /^\d+$/.test(String(remRaw)) ? Number(remRaw) : null;

  const retryRaw = headers["retry-after"];
  let retryAfterMs: number | null = null;
  if (retryRaw !== undefined && retryRaw !== null && /^\d+$/.test(String(retryRaw))) {
    retryAfterMs = Math.min(Number(retryRaw) * 1000, 300_000);
  } else if (remaining === 0 && headers["x-ratelimit-reset"]) {
    const resetSec = Number(headers["x-ratelimit-reset"]);
    if (Number.isFinite(resetSec) && resetSec > 0) {
      retryAfterMs = Math.min(Math.max(1_000, resetSec * 1000 - Date.now() + 1_000), 300_000);
    }
  }
  return { remaining, retryAfterMs };
}

export async function postScanCheckRun(octokit: ChecksClient, p: ScanCheckParams) {
  const built = buildScanCheckRunOutput(p);
  const firstBatch = built.annotationBatches[0];
  const checkName =
    typeof p.checkName === "string" && p.checkName.trim()
      ? p.checkName.trim().slice(0, MAX_CHECK_RUN_TITLE_CHARS)
      : SCAN_CHECK_NAME;

  const output: {
    title: string;
    summary: string;
    annotations?: CheckAnnotation[];
  } = {
    title: built.title,
    summary: built.summary,
  };

  if (firstBatch && firstBatch.length > 0) {
    output.annotations = firstBatch;
  }

  let result: unknown;
  let checkRunId = p.checkRunId;

  if (checkRunId && typeof octokit.rest.checks.update === "function") {
    result = await octokit.rest.checks.update({
      owner: p.owner,
      repo: p.repo,
      check_run_id: checkRunId,
      name: checkName,
      head_sha: p.headSha,
      status: "completed",
      conclusion: built.conclusion,
      ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
      ...(p.actions !== undefined ? { actions: p.actions } : {}),
      output,
    });
  } else {
    result = await octokit.rest.checks.create({
      owner: p.owner,
      repo: p.repo,
      name: checkName,
      head_sha: p.headSha,
      status: "completed",
      conclusion: built.conclusion,
      ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
      ...(p.actions !== undefined && p.actions.length > 0 ? { actions: p.actions } : {}),
      output,
    });

    checkRunId =
      (result as { data?: { id?: number }; id?: number } | undefined)?.data?.id ??
      (result as { id?: number } | undefined)?.id;
  }

  if (checkRunId && typeof octokit.rest.checks.update === "function") {
    for (let i = 1; i < built.annotationBatches.length; i++) {
      await octokit.rest.checks.update({
        owner: p.owner,
        repo: p.repo,
        check_run_id: checkRunId,
        ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
        output: {
          title: built.title,
          summary: built.summary,
          annotations: built.annotationBatches[i],
        },
      });
    }
  }

  return result;
}

/** Fail-closed: a scan that crashed must not look like a pass. */
export async function postScanErrorCheckRun(
  octokit: ChecksClient,
  p: {
    owner: string;
    repo: string;
    headSha: string;
    reason: string;
    checkRunId?: number;
  } & CheckRunDetailsTarget,
) {
  const built = buildErrorCheckRunOutput(p.reason, p);
  const output = { title: built.title, summary: built.summary };

  if (p.checkRunId && typeof octokit.rest.checks.update === "function") {
    return octokit.rest.checks.update({
      owner: p.owner,
      repo: p.repo,
      check_run_id: p.checkRunId,
      name: SCAN_CHECK_NAME,
      head_sha: p.headSha,
      status: "completed",
      conclusion: built.conclusion,
      ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
      output,
    });
  }

  return octokit.rest.checks.create({
    owner: p.owner,
    repo: p.repo,
    name: SCAN_CHECK_NAME,
    head_sha: p.headSha,
    status: "completed",
    conclusion: built.conclusion,
    ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
    output,
  });
}

/**
 * Marks a check run as neutral or cancelled when an in-flight scan is interrupted
 * by worker shutdown, reschedule, or termination (#1894).
 * Ensures pull requests are never left with a check run stuck in "in progress".
 */
export async function postScanCancelledCheckRun(
  octokit: ChecksClient,
  p: {
    owner: string;
    repo: string;
    headSha: string;
    reason?: string;
    checkRunId?: number;
    conclusion?: "neutral" | "cancelled";
  } & CheckRunDetailsTarget,
) {
  const built = buildCancelledCheckRunOutput(p);
  const output = { title: built.title, summary: built.summary };

  if (p.checkRunId && typeof octokit.rest.checks.update === "function") {
    return octokit.rest.checks.update({
      owner: p.owner,
      repo: p.repo,
      check_run_id: p.checkRunId,
      name: SCAN_CHECK_NAME,
      head_sha: p.headSha,
      status: "completed",
      conclusion: built.conclusion,
      ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
      output,
    });
  }

  return octokit.rest.checks.create({
    owner: p.owner,
    repo: p.repo,
    name: SCAN_CHECK_NAME,
    head_sha: p.headSha,
    status: "completed",
    conclusion: built.conclusion,
    ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
    output,
  });
}

/**
 * Posts or updates a neutral check run when a PR scan is skipped early (#1982).
 * e.g. for draft PRs or excluded bot authors configured in .secureflow.json.
 */
export async function postScanSkippedCheckRun(
  octokit: ChecksClient,
  p: {
    owner: string;
    repo: string;
    headSha: string;
    reason: string;
    checkRunId?: number;
  } & CheckRunDetailsTarget,
) {
  const built = buildSkippedCheckRunOutput(p.reason, p);
  const output = { title: built.title, summary: built.summary };

  if (p.checkRunId && typeof octokit.rest.checks.update === "function") {
    return octokit.rest.checks.update({
      owner: p.owner,
      repo: p.repo,
      check_run_id: p.checkRunId,
      name: SCAN_CHECK_NAME,
      head_sha: p.headSha,
      status: "completed",
      conclusion: built.conclusion,
      ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
      output,
    });
  }

  return octokit.rest.checks.create({
    owner: p.owner,
    repo: p.repo,
    name: SCAN_CHECK_NAME,
    head_sha: p.headSha,
    status: "completed",
    conclusion: built.conclusion,
    ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
    output,
  });
}

/** Creates (or updates) the initial Check Run in `queued` status as soon as a webhook is accepted (#2553). */
export async function postQueuedCheckRun(
  octokit: ChecksClient,
  p: {
    owner: string;
    repo: string;
    headSha: string;
    checkRunId?: number;
    summary?: string;
  } & CheckRunDetailsTarget,
): Promise<{ checkRunId?: number; result?: unknown }> {
  const built = buildQueuedCheckRunOutput(p.summary, p);
  const output = { title: built.title, summary: built.summary };
  let result: unknown;

  if (p.checkRunId && typeof octokit.rest.checks.update === "function") {
    result = await octokit.rest.checks.update({
      owner: p.owner,
      repo: p.repo,
      check_run_id: p.checkRunId,
      name: SCAN_CHECK_NAME,
      head_sha: p.headSha,
      status: "queued",
      ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
      output,
    });
  } else {
    result = await octokit.rest.checks.create({
      owner: p.owner,
      repo: p.repo,
      name: SCAN_CHECK_NAME,
      head_sha: p.headSha,
      status: "queued",
      ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
      output,
    });
  }

  return {
    checkRunId: extractCheckRunId(result, p.checkRunId),
    result,
  };
}

/** Transitions an existing Check Run (or creates one if absent) to `in_progress` for the active scan stage (#2553). */
export async function postInProgressCheckRun(
  octokit: ChecksClient,
  p: {
    owner: string;
    repo: string;
    headSha: string;
    checkRunId?: number;
    stage?: Exclude<ScanStage, "queued">;
    filesCount?: number;
    title?: string;
    summary?: string;
    startedAt?: string;
  } & CheckRunDetailsTarget,
): Promise<{ checkRunId?: number; result?: unknown }> {
  const built = buildInProgressCheckRunOutput(p.stage ?? "analyzing", {
    filesCount: p.filesCount,
    title: p.title,
    summary: p.summary,
    detailsUrl: p.detailsUrl,
    scanResultId: p.scanResultId,
    pullRequestId: p.pullRequestId,
    repositoryId: p.repositoryId,
    baseUrl: p.baseUrl,
    traceId: p.traceId,
  });
  const output = { title: built.title, summary: built.summary };
  let result: unknown;

  if (p.checkRunId && typeof octokit.rest.checks.update === "function") {
    result = await octokit.rest.checks.update({
      owner: p.owner,
      repo: p.repo,
      check_run_id: p.checkRunId,
      name: SCAN_CHECK_NAME,
      head_sha: p.headSha,
      status: "in_progress",
      ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
      ...(p.startedAt ? { started_at: p.startedAt } : {}),
      output,
    });
  } else {
    result = await octokit.rest.checks.create({
      owner: p.owner,
      repo: p.repo,
      name: SCAN_CHECK_NAME,
      head_sha: p.headSha,
      status: "in_progress",
      ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
      ...(p.startedAt ? { started_at: p.startedAt } : {}),
      output,
    });
  }

  return {
    checkRunId: extractCheckRunId(result, p.checkRunId),
    result,
  };
}

/** Concludes an existing or new Check Run as `timed_out` with a clear explanation (#2553). */
export async function postScanTimeoutCheckRun(
  octokit: ChecksClient,
  p: {
    owner: string;
    repo: string;
    headSha: string;
    reason?: string;
    checkRunId?: number;
  } & CheckRunDetailsTarget,
) {
  const built = buildTimeoutCheckRunOutput(p.reason, p);
  const output = { title: built.title, summary: built.summary };

  if (p.checkRunId && typeof octokit.rest.checks.update === "function") {
    return octokit.rest.checks.update({
      owner: p.owner,
      repo: p.repo,
      check_run_id: p.checkRunId,
      name: SCAN_CHECK_NAME,
      head_sha: p.headSha,
      status: "completed",
      conclusion: built.conclusion,
      ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
      output,
    });
  }

  return octokit.rest.checks.create({
    owner: p.owner,
    repo: p.repo,
    name: SCAN_CHECK_NAME,
    head_sha: p.headSha,
    status: "completed",
    conclusion: built.conclusion,
    ...(built.detailsUrl ? { details_url: built.detailsUrl } : {}),
    output,
  });
}

export interface CheckRunStageTrackerOptions extends CheckRunDetailsTarget {
  owner: string;
  repo: string;
  headSha: string;
  checkRunId?: number;
  minUpdateIntervalMs?: number;
  onCheckRunId?: (checkRunId: number) => void;
}

export interface CheckRunStageTracker {
  updateStage: (
    stage: Exclude<ScanStage, "queued">,
    meta?: { filesCount?: number; title?: string; summary?: string; force?: boolean },
  ) => Promise<number | undefined>;
  getCheckRunId: () => number | undefined;
  setCheckRunId: (id: number | undefined) => void;
  isRateLimited: () => boolean;
}

/**
 * Coordinates progressive `in_progress` Check Run updates across scan stages while
 * respecting GitHub API rate limits and debouncing rapid consecutive transitions (#2553).
 */
export function createCheckRunStageTracker(
  octokit: ChecksClient,
  options: CheckRunStageTrackerOptions,
): CheckRunStageTracker {
  let currentCheckRunId = options.checkRunId;
  let lastUpdatedAt = 0;
  let rateLimitedUntil = 0;
  const startedAt = new Date().toISOString();
  const minUpdateIntervalMs = options.minUpdateIntervalMs ?? 1_500;

  return {
    getCheckRunId: () => currentCheckRunId,
    setCheckRunId: (id: number | undefined) => {
      currentCheckRunId = id;
      if (id !== undefined) options.onCheckRunId?.(id);
    },
    isRateLimited: () => Date.now() < rateLimitedUntil,
    updateStage: async (stage, meta) => {
      const now = Date.now();
      if (now < rateLimitedUntil) {
        return currentCheckRunId;
      }

      if (
        !meta?.force &&
        currentCheckRunId !== undefined &&
        lastUpdatedAt > 0 &&
        now - lastUpdatedAt < minUpdateIntervalMs
      ) {
        return currentCheckRunId;
      }

      try {
        const res = await postInProgressCheckRun(octokit, {
          owner: options.owner,
          repo: options.repo,
          headSha: options.headSha,
          checkRunId: currentCheckRunId,
          stage,
          filesCount: meta?.filesCount,
          title: meta?.title,
          summary: meta?.summary,
          startedAt,
          detailsUrl: options.detailsUrl,
          scanResultId: options.scanResultId,
          pullRequestId: options.pullRequestId,
          repositoryId: options.repositoryId,
          baseUrl: options.baseUrl,
        });
        lastUpdatedAt = Date.now();

        if (res.checkRunId !== undefined) {
          currentCheckRunId = res.checkRunId;
          options.onCheckRunId?.(res.checkRunId);
        }

        const quota = parseRemainingRateLimit(res.result);
        if (quota.remaining !== null && quota.remaining <= 1) {
          rateLimitedUntil = Date.now() + (quota.retryAfterMs ?? 60_000);
        }
      } catch (err) {
        if (isGitHubApiRateLimitError(err)) {
          rateLimitedUntil = Date.now() + extractGitHubRetryAfterMs(err);
        }
      }

      return currentCheckRunId;
    },
  };
}
