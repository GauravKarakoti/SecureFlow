import {
  parseSeverity,
  SEVERITY_EMOJI,
  SEVERITY_ORDER,
  severityBadge,
  severityRank,
} from "@/lib/severity";
import { resolvePolicyGuidance } from "@/lib/policies/built-in";
import { maskFindingText } from "@/lib/armor/secret-masking";
import {
  isSecretFindingType,
  renderSecretHistoryRewriteMarkdown,
} from "@/lib/findings/secret-history-rewrite";
import { extractPresetFromComplianceTags } from "@/lib/policies/presets";
import { sanitizeHttpsUrl, sanitizeModelCommentMarkdown } from "./sanitize-comment-markdown";
import {
  loadBaseCodeOwners,
  ownersForPath,
  type CodeOwnersBase,
  type CodeOwnersClient,
} from "./codeowners";
import {
  compareFindingsByRisk,
  formatRiskSignalsSummary,
  type RiskAssessableFinding,
  type RiskSignalContribution,
} from "@/lib/scanner/finding-risk-score";
import { SECUREFLOW_COMMENT_MARKER, formatScanMetadata } from "./sticky-comment";

export { SECUREFLOW_COMMENT_MARKER, formatScanMetadata };

export type PrCommentFormat = "detailed" | "compact";

export const DEFAULT_PR_COMMENT_FORMAT: PrCommentFormat = "detailed";

/**
 * Normalizes a persisted or user-supplied PR comment format setting, keeping
 * `"detailed"` as the safe default for empty or unknown values.
 */
export function normalizePrCommentFormat(value: unknown): PrCommentFormat {
  if (typeof value === "string" && value.trim().toLowerCase() === "compact") {
    return "compact";
  }
  return "detailed";
}

/** Hard byte limit enforced by GitHub PR issue comments (64 KiB). */
export const MAX_PR_COMMENT_BYTES = 65_536;

/** Safety margin kept below GitHub's 65,536-byte limit so metadata/encoding overhead never trips the API cap (#2588). */
export const PR_COMMENT_SAFE_MARGIN_BYTES = 1_536;

/** Default safe byte budget enforced on generated PR comments (#2588). */
export const SAFE_PR_COMMENT_BYTES = MAX_PR_COMMENT_BYTES - PR_COMMENT_SAFE_MARGIN_BYTES;

/**
 * The summary comment the webhook worker posts on a pull request.
 *
 * Moved out of the worker's job handler, where it was an inline closure that
 * no test could reach, to fix two rendering defects:
 *
 *  - The explanation was quoted as `> ${explanation}`. A Markdown blockquote
 *    ends at the first blank line, and the model's explanations are usually
 *    several paragraphs, so only the first paragraph was quoted and the rest
 *    ran on as ordinary text, visually merged with the heading of the next
 *    finding.
 *  - The file path was wrapped in a fixed pair of backticks, so a path
 *    containing one (legal in git) closed the code span early.
 */

export interface ScanReportFinding {
  id?: string;
  fingerprint?: string | null;
  severity: unknown;
  type: string;
  fileLocation: string;
  explanation?: string | null;
  remediation?: string | null;
  promptInjectionSuspected?: boolean;
  verifiedPatch?: boolean;
  readyFix?: boolean;
  patchNote?: string;
  policyName?: string | null;
  presetName?: string | null;
  complianceTags?: readonly string[];
  helpUrl?: string | null;
  guidance?: string | null;
  detectionSource?: string;
  sources?: readonly string[];
  modelExplanation?: string;
  riskScore?: number;
  riskSignals?: readonly RiskSignalContribution[];
}

export interface ActivePresetReport {
  id: string;
  name: string;
  framework: string;
}

export interface SuppressedFindingReport {
  severity: unknown;
  type: string;
  fileLocation: string;
  line?: number;
  reason: string;
  expires?: string;
}

export interface RejectedSuppressionReport {
  fileLocation: string;
  line?: number;
  reason: string;
  findingType?: string;
  severity?: unknown;
}

export interface ExpiredIgnoreRuleReport {
  pattern: string;
  expires: string;
  reason?: string;
}

export interface AppliedPolicyScopeReport {
  paths: string[];
  enable?: string[];
  disable?: string[];
  matchedFiles?: string[];
  fileCount?: number;
}

export interface ScanReportSummaryInput {
  /** The findings to write out in this comment. */
  findings: readonly ScanReportFinding[];
  /** Every finding reported on the PR, including those annotated inline. */
  totalFindings: number;
  /** How many findings were posted as inline review comments. */
  inlineCount: number;
  /** Partial-coverage notice from `formatCoverageNotice`, if any. */
  coverageNotice?: string | null;
  /** Findings suppressed via inline directives. */
  suppressedFindings?: readonly SuppressedFindingReport[];
  /** Inline suppression directives that were rejected or ignored. */
  rejectedSuppressions?: readonly RejectedSuppressionReport[];
  /** Previously triaged/dismissed findings on this repository suppressed during the scan. */
  previouslyDismissedCount?: number;
  /** Findings suppressed by installation-wide suppression rules (#1891). */
  ruleSuppressedCount?: number;
  /** Scanned commit SHA to show in the report. */
  commitSha?: string | null;
  /** Scan timestamp to show in the report. */
  scanTime?: string | Date | null;
  /** Ignore rules (.secureflowignore) that have expired. */
  expiredIgnoreRules?: readonly ExpiredIgnoreRuleReport[];
  /** Policy scopes applied to changed files (#1868). */
  appliedPolicyScopes?: readonly AppliedPolicyScopeReport[];
  /** Active framework policy presets evaluated on this scan (#2166). */
  activePresets?: readonly ActivePresetReport[];
  /** Number of files skipped by built-in default ignore patterns (#1983). */
  defaultSkippedCount?: number;
  /** Optional token budget or low-cost mode notice (#2135). */
  budgetNotice?: string | null;
  /** Files omitted from scanning due to size or timeout limits (#2140). */
  unscannedFiles?: ReadonlyArray<{ filename: string; reason: string } | string>;
  /** Files explicitly excluded from scanning by `.secureflowignore` (#2499). */
  excludedFiles?: readonly string[];
  /** Break-glass override banner details when a blocked gate is overridden (#2140). */
  override?: {
    isOverridden?: boolean;
    actor?: string | null;
    reason?: string | null;
    expiresAt?: string | Date | null;
  };
  ownership?: {
    byPath: ReadonlyMap<string, readonly string[]>;
    inlinePaths: readonly string[];
  };
  /** GitHub login of the pull request author for CRITICAL finding notices. */
  prAuthor?: string | null;
  /** Full set of active findings (including inline ones) for CRITICAL notice checks. */
  allFindings?: readonly ScanReportFinding[];
  /** Fingerprints of CRITICAL findings already notified on prior scans of this PR. */
  previouslyNotifiedCriticalFingerprints?: ReadonlySet<string>;
  /** Output verbosity mode ("detailed" [default] or "compact"). */
  commentFormat?: PrCommentFormat;
  /** Optional byte budget override for testing; defaults to SAFE_PR_COMMENT_BYTES (64,000). */
  maxBytes?: number;
  /** Whether to include decorative severity emoji alongside text severity labels (default: true). */
  includeEmoji?: boolean;
}

export interface PriorCriticalFindingLookupClient {
  finding?: {
    findMany?: (args: {
      where: { severity: "CRITICAL"; scanResult: { pullRequest: { githubId: bigint } } };
      select: { fingerprint: true };
    }) => Promise<ReadonlyArray<{ fingerprint?: string | null }>>;
  };
}

/**
 * Look up fingerprints of CRITICAL findings already reported on earlier scans
 * of this pull request so rescans do not re-ping authors or CODEOWNERS.
 */
export async function loadPreviouslyNotifiedCriticalFingerprints(
  prismaClient: PriorCriticalFindingLookupClient | null | undefined,
  pullRequestGithubId: number | bigint | null | undefined,
  findings: readonly ScanReportFinding[],
): Promise<Set<string> | undefined> {
  const hasCritical = findings.some((finding) => parseSeverity(finding.severity) === "CRITICAL");
  if (!hasCritical || pullRequestGithubId == null) return undefined;

  const findMany = prismaClient?.finding?.findMany;
  if (typeof findMany !== "function") return undefined;

  const rows = await findMany({
    where: {
      severity: "CRITICAL",
      scanResult: {
        pullRequest: { githubId: BigInt(pullRequestGithubId) },
      },
    },
    select: { fingerprint: true },
  });

  return new Set(
    rows
      .map((row) => row.fingerprint)
      .filter((fp): fp is string => typeof fp === "string" && fp.length > 0),
  );
}

/**
 * Truncates a UTF-8 Markdown body cleanly at `maxBytes` without splitting
 * multibyte characters.
 */
export function truncateMarkdownToBytes(
  text: string,
  maxBytes: number,
  dashboardUrl?: string,
): string {
  if (Buffer.byteLength(text, "utf8") <= maxBytes) {
    return text;
  }
  const dashboardSuffix = dashboardUrl
    ? ` [Inspect all findings in the SecureFlow dashboard](${dashboardUrl}).`
    : "";
  const notice = `\n\n> ⚠️ **Output truncated to stay within GitHub size limits.**${dashboardSuffix}\n`;
  const target = Math.max(0, maxBytes - Buffer.byteLength(notice, "utf8"));
  let cut = Buffer.from(text, "utf8").subarray(0, target).toString("utf8");
  // Drop a potentially split trailing replacement character from multibyte boundary
  if (cut.endsWith("\uFFFD")) {
    cut = cut.slice(0, -1);
  }
  return cut + notice;
}

function buildTruncationNotice(omittedCount: number, dashboardUrl: string): string {
  return `> ⚠️ **Report truncated to stay within GitHub's 65,536-byte comment limit.** (${omittedCount} additional finding(s) omitted — [inspect all findings in the SecureFlow dashboard](${dashboardUrl}).)\n\n`;
}

function resolveEffectiveCommentBytes(maxBytes?: number): number {
  if (typeof maxBytes === "number" && Number.isFinite(maxBytes)) {
    return Math.min(MAX_PR_COMMENT_BYTES, Math.max(256, Math.floor(maxBytes)));
  }
  return SAFE_PR_COMMENT_BYTES;
}

function renderFindingBlock(
  f: ScanReportFinding,
  appUrl: string,
  ownership?: ScanReportSummaryInput["ownership"],
  includeEmoji: boolean = true,
): string {
  const cleanType = sanitizeModelCommentMarkdown(maskFindingText(f.type))
    .replace(/[`\r\n]/g, "")
    .trim();
  let block = `#### ${severityBadge(f.severity, { includeEmoji })} | **${cleanType}** in ${toCodeSpan(f.fileLocation)}\n`;
  if (typeof f.riskScore === "number" && Number.isFinite(f.riskScore)) {
    const signalsSummary = formatRiskSignalsSummary(f.riskSignals, true);
    block += `**Risk Score:** ${Math.round(f.riskScore)}/100${signalsSummary ? ` — ${signalsSummary}` : ""}\n\n`;
  }
  if (f.sources && f.sources.length > 1) {
    const formattedSources = f.sources
      .map((s) => sanitizeModelCommentMarkdown(String(s)).trim())
      .filter(Boolean)
      .join(" + ");
    if (formattedSources) {
      block += `**Sources:** ${formattedSources}\n\n`;
    }
  }
  const presetName = f.presetName || extractPresetFromComplianceTags(f.complianceTags)?.presetName;
  if (presetName) {
    block += `**Preset:** ${presetName}${f.policyName ? ` — \`${f.policyName}\`` : ""}\n\n`;
  }
  if (ownership) block += `**Owners:** ${formatOwners(ownership.byPath.get(f.fileLocation))}\n\n`;
  if (f.id) {
    block += `🔗 [View Finding Details](${appUrl}/dashboard/findings/${f.id})\n\n`;
  }
  const policyInfo = resolvePolicyGuidance(f);
  const helpUrl = f.helpUrl ? sanitizeHttpsUrl(f.helpUrl) : policyInfo.helpUrl;
  const guidance = f.guidance
    ? sanitizeModelCommentMarkdown(maskFindingText(f.guidance))
    : policyInfo.guidance;
  if (helpUrl) {
    block += `📖 [How to fix](${helpUrl})${guidance ? ` — ${guidance}` : ""}\n\n`;
  }
  if (f.promptInjectionSuspected) {
    block += INJECTION_WARNING(f.severity, includeEmoji);
  }
  const safeExplanation = sanitizeModelCommentMarkdown(maskFindingText(f.explanation ?? ""));
  const safeModelExplanation = sanitizeModelCommentMarkdown(
    maskFindingText(f.modelExplanation ?? ""),
  );
  const safeRemediation = sanitizeModelCommentMarkdown(maskFindingText(f.remediation ?? ""));
  const combinedExplanation =
    safeModelExplanation && safeModelExplanation !== safeExplanation
      ? safeExplanation
        ? `${safeExplanation}\n\n**Model analysis:** ${safeModelExplanation}`
        : safeModelExplanation
      : safeExplanation;
  block += `${toBlockquote(combinedExplanation)}\n\n`;
  const patchBadge = f.verifiedPatch ? " (Verified Ready Fix)" : "";
  block += `<details>\n<summary><b>🛠️ View Remediation Suggestions${patchBadge}</b></summary>\n\n`;
  block += `${safeRemediation}\n\n`;
  if (f.patchNote) {
    block += `> ℹ️ ${sanitizeModelCommentMarkdown(maskFindingText(f.patchNote))}\n\n`;
  }
  block += `</details>\n\n`;
  if (isSecretFindingType(f.type)) {
    block += `${renderSecretHistoryRewriteMarkdown(f.fileLocation)}\n\n`;
  }
  block += `---\n\n`;
  return block;
}

export interface CleanScanCommentOptions {
  analyzedFilesCount: number;
  commitSha?: string | null;
  scanTime?: string | Date | null;
  previouslyDismissedCount?: number;
  ruleSuppressedCount?: number;
  suppressedFindings?: readonly SuppressedFindingReport[];
  rejectedSuppressions?: readonly RejectedSuppressionReport[];
  expiredIgnoreRules?: readonly ExpiredIgnoreRuleReport[];
  defaultSkippedCount?: number;
  coverageNotice?: string | null;
  unscannedFiles?: ReadonlyArray<{ filename: string; reason: string } | string>;
  excludedFiles?: readonly string[];
  commentFormat?: PrCommentFormat;
}

/**
 * Formats active and rejected/expired inline suppression sections for PR comments (#2923).
 */
export function renderInlineSuppressionsSection(
  suppressedFindings: readonly SuppressedFindingReport[] = [],
  rejectedSuppressions: readonly RejectedSuppressionReport[] = [],
): { summaryNotes: string; footerSections: string } {
  let summaryNotes = "";
  let footerSections = "";

  if (suppressedFindings.length > 0) {
    summaryNotes += `🔕 **${suppressedFindings.length}** finding(s) suppressed via inline directives.\n\n`;
    footerSections += `### 🔕 Suppressed Findings (${suppressedFindings.length})\n\n`;
    for (const s of suppressedFindings) {
      const loc = s.line ? `${s.fileLocation}:${s.line}` : s.fileLocation;
      const expiryText = s.expires ? ` (expires ${s.expires})` : "";
      footerSections += `- ${severityBadge(s.severity)} | **${s.type}** in ${toCodeSpan(loc)} — reason: ${maskFindingText(s.reason)}${expiryText}\n`;
    }
    footerSections += `\n`;
  }

  if (rejectedSuppressions.length > 0) {
    summaryNotes += `⚠️ **${rejectedSuppressions.length}** inline suppression directive(s) rejected or ignored.\n\n`;
    footerSections += `### ⚠️ Rejected / Ignored Suppressions (${rejectedSuppressions.length})\n\n`;
    for (const r of rejectedSuppressions) {
      const loc = r.line ? `${r.fileLocation}:${r.line}` : r.fileLocation;
      footerSections += `- Directive in ${toCodeSpan(loc)}: ${maskFindingText(r.reason)}\n`;
    }
    footerSections += `\n`;
  }

  return { summaryNotes, footerSections };
}

/**
 * Formats files excluded by `.secureflowignore` cleanly for PR comments (#2499).
 */
export function renderExcludedFilesSection(excludedFiles?: readonly string[]): string {
  if (!excludedFiles || excludedFiles.length === 0) return "";

  let section = `> 🙈 **${excludedFiles.length} file${excludedFiles.length === 1 ? "" : "s"} excluded** by \`.secureflowignore\`:\n`;
  for (const filename of excludedFiles.slice(0, 25)) {
    section += `> - ${toCodeSpan(filename)}\n`;
  }
  if (excludedFiles.length > 25) {
    section += `> - *...and ${excludedFiles.length - 25} more excluded file(s)*\n`;
  }
  section += `\n`;
  return section;
}

/**
 * Formats the unscanned / skipped / truncated files list cleanly for PR comments (#2359).
 */
export function renderUnscannedFilesSection(
  unscannedFiles: ReadonlyArray<{ filename: string; reason: string } | string>,
): string {
  if (!unscannedFiles || unscannedFiles.length === 0) return "";

  let section = `> ⚠️ **${unscannedFiles.length} file(s) were not scanned** (too large or scan deadline exceeded):\n`;
  for (const item of unscannedFiles.slice(0, 25)) {
    const filename = typeof item === "string" ? item : item.filename;
    const reason = typeof item === "string" ? "skipped" : item.reason;
    section += `> - \`${filename}\` (${reason})\n`;
  }
  if (unscannedFiles.length > 25) {
    section += `> - *...and ${unscannedFiles.length - 25} more unscanned file(s)*\n`;
  }
  section += `\n`;
  return section;
}

/**
 * Renders the PR comment body for a clean scan (0 active vulnerabilities) (#2140).
 */
export const SEVERITY_GUIDE_PATH = "/severity-levels";
export const SEVERITY_GUIDE_URL = "https://secureflow-docs.netlify.app/severity-levels";

export function buildSeverityGuideUrl(baseDocsUrl = "https://secureflow-docs.netlify.app"): string {
  return `${baseDocsUrl.replace(/\/+$/, "")}${SEVERITY_GUIDE_PATH}`;
}

export function formatSeverityGuideFooter(baseDocsUrl?: string): string {
  return `📖 [Severity levels & PR blocking guide](${buildSeverityGuideUrl(baseDocsUrl)})`;
}

export function renderCleanScanComment(options: CleanScanCommentOptions): string {
  const dismissedNotice =
    options.previouslyDismissedCount && options.previouslyDismissedCount > 0
      ? `\n\n🛡️ **${options.previouslyDismissedCount} previously dismissed** finding(s) were suppressed for this repository.`
      : "";

  const ruleNotice =
    options.ruleSuppressedCount && options.ruleSuppressedCount > 0
      ? `\n\n🛡️ **${options.ruleSuppressedCount}** finding(s) were suppressed by installation suppression rule(s).`
      : "";

  const expiredNotice =
    options.expiredIgnoreRules && options.expiredIgnoreRules.length > 0
      ? `\n\n### ⚠️ Expired Ignore Rules (${options.expiredIgnoreRules.length})\n\n` +
        options.expiredIgnoreRules
          .map(
            (r) =>
              `- ⚠️ ignore rule \`${r.pattern}\` expired on ${r.expires}${
                r.reason ? ` — reason: ${r.reason}` : ""
              }`,
          )
          .join("\n")
      : "";

  const defaultSkippedNotice =
    options.defaultSkippedCount && options.defaultSkippedCount > 0
      ? `\n\nℹ️ **${options.defaultSkippedCount} file${options.defaultSkippedCount === 1 ? "" : "s"}** skipped by default ignore patterns.`
      : "";

  const unscannedSection = options.unscannedFiles?.length
    ? `\n\n${renderUnscannedFilesSection(options.unscannedFiles).trimEnd()}`
    : "";

  const excludedSection = options.excludedFiles?.length
    ? `\n\n${renderExcludedFilesSection(options.excludedFiles).trimEnd()}`
    : "";

  const summaryLine = options.unscannedFiles?.length
    ? `⚠️ **Partial scan completed:** No vulnerabilities found in the **${options.analyzedFilesCount}** analyzed file(s), but **${options.unscannedFiles.length}** file(s) were skipped or truncated.`
    : `✅ Scan completed successfully. No vulnerabilities found in the **${options.analyzedFilesCount}** analyzed files.`;

  const appUrl = (process.env.NEXT_PUBLIC_APP_URL || "").replace(/\/+$/, "");
  const format = normalizePrCommentFormat(options.commentFormat);
  const compactDashboardLink =
    format === "compact"
      ? `\n\n🔗 [View Full Report in Dashboard](${appUrl}/dashboard/findings)`
      : "";

  const inlineSuppressed = options.suppressedFindings ?? [];
  const inlineRejected = options.rejectedSuppressions ?? [];
  const inlineSections = renderInlineSuppressionsSection(inlineSuppressed, inlineRejected);
  const inlineCompactNote =
    inlineSuppressed.length > 0 || inlineRejected.length > 0
      ? `\n\n${inlineSections.summaryNotes.trimEnd()}`
      : "";
  const inlineFullNotice =
    inlineSuppressed.length > 0 || inlineRejected.length > 0
      ? `\n\n${inlineSections.summaryNotes}${inlineSections.footerSections.trimEnd()}`
      : "";

  const body =
    `${SECUREFLOW_COMMENT_MARKER}\n### 🛡️ SecureFlow AI Security Report\n\n` +
    formatScanMetadata({ commitSha: options.commitSha, scanTime: options.scanTime }) +
    summaryLine +
    (format === "compact"
      ? `${compactDashboardLink}${dismissedNotice}${ruleNotice}${inlineCompactNote}`
      : `${unscannedSection}${excludedSection}${dismissedNotice}${ruleNotice}${inlineFullNotice}${expiredNotice}${defaultSkippedNotice}${
          options.coverageNotice ? `\n\n${options.coverageNotice}` : ""
        }`) +
    `\n\n${formatSeverityGuideFooter()}`;

  return truncateMarkdownToBytes(body, SAFE_PR_COMMENT_BYTES);
}

/** Quote every line of `text`, so a multi-paragraph value stays one blockquote. */
export function toBlockquote(text: string): string {
  return text
    .replace(/\r\n?/g, "\n")
    .trim()
    .split("\n")
    .map((line) => (line.trim() === "" ? ">" : `> ${line}`))
    .join("\n");
}

/**
 * Wrap `value` in a code span that survives the content it holds (CommonMark
 * 6.1): the fence is one backtick longer than the longest run inside, padded
 * when the value starts or ends with a backtick.
 */
export function toCodeSpan(value: string): string {
  const text = value.replace(/\r?\n/g, " ");
  const longestRun = Math.max(0, ...[...text.matchAll(/`+/g)].map((m) => m[0].length));
  const fence = "`".repeat(longestRun + 1);
  const padding = text.startsWith("`") || text.endsWith("`") ? " " : "";
  return `${fence}${padding}${text}${padding}${fence}`;
}

const INJECTION_WARNING = (severity: unknown, includeEmoji: boolean = true) =>
  `> ⚠️ **AI explanation may be unreliable for this finding — verify manually.** The code snippet triggered prompt-injection heuristics or produced a severity-inconsistent response. Trust the ${severityBadge(severity, { includeEmoji })} badge from the static scanner above the AI narrative.\n\n`;

function formatOwners(owners: readonly string[] | undefined): string {
  return owners?.length ? owners.map(toCodeSpan).join(", ") : "Unowned";
}

function renderOwnershipSummary(
  findings: readonly ScanReportFinding[],
  { byPath, inlinePaths }: NonNullable<ScanReportSummaryInput["ownership"]>,
): string {
  const owners = new Map<string, number>();
  for (const path of [...findings.map((finding) => finding.fileLocation), ...inlinePaths]) {
    const assigned = byPath.get(path);
    for (const owner of assigned?.length ? assigned : ["Unowned"]) {
      owners.set(owner, (owners.get(owner) ?? 0) + 1);
    }
  }

  if (owners.size === 0) return "";
  const counts = [...owners]
    .map(([owner, count]) => `${owner === "Unowned" ? owner : toCodeSpan(owner)} (${count})`)
    .join(", ");
  let body = `**By owner:** ${counts}\n\n`;
  if (inlinePaths.length) {
    const paths = new Map<string, number>();
    for (const path of inlinePaths) paths.set(path, (paths.get(path) ?? 0) + 1);
    body += "#### Owners of findings posted inline\n\n";
    for (const [path, count] of paths) {
      body += `- ${toCodeSpan(path)} (${count}) — ${formatOwners(byPath.get(path))}\n`;
    }
    body += "\n";
  }
  return body;
}

/**
 * Render a short high-visibility alert mentioning the PR author and affected
 * CODEOWNERS when at least one unnotified CRITICAL finding is present.
 */
export function renderCriticalAttentionNotice({
  findings,
  allFindings,
  ownership,
  prAuthor,
  previouslyNotifiedCriticalFingerprints,
}: Pick<
  ScanReportSummaryInput,
  "findings" | "allFindings" | "ownership" | "prAuthor" | "previouslyNotifiedCriticalFingerprints"
>): string {
  const candidates = allFindings ?? findings;
  const criticalFindings = candidates.filter(
    (finding) => parseSeverity(finding.severity) === "CRITICAL",
  );
  if (criticalFindings.length === 0) return "";

  const unnotifiedCritical = previouslyNotifiedCriticalFingerprints
    ? criticalFindings.filter(
        (finding) =>
          !finding.fingerprint || !previouslyNotifiedCriticalFingerprints.has(finding.fingerprint),
      )
    : criticalFindings;
  if (unnotifiedCritical.length === 0) return "";

  const mentions: string[] = [];
  const seen = new Set<string>();
  const addHandle = (raw: string | null | undefined) => {
    const trimmed = raw?.trim();
    if (!trimmed || /\s/.test(trimmed)) return;
    const bare = trimmed.replace(/^@+/, "");
    if (!bare) return;
    const mention = `@${bare}`;
    const key = mention.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      mentions.push(mention);
    }
  };

  addHandle(prAuthor);

  if (ownership) {
    for (const finding of unnotifiedCritical) {
      const fileOwners = ownership.byPath.get(finding.fileLocation) ?? [];
      for (const owner of fileOwners) {
        // CODEOWNERS entries starting with @ are GitHub user/team handles.
        if (owner.trim().startsWith("@")) {
          addHandle(owner);
        }
      }
    }
  }

  if (mentions.length === 0) return "";

  const countLabel =
    unnotifiedCritical.length === 1
      ? "1 CRITICAL finding requires"
      : `${unnotifiedCritical.length} CRITICAL findings require`;

  return `> 🚨 **Critical Finding Alert:** ${countLabel} immediate attention — ${mentions.join(", ")}.\n\n`;
}

const SEVERITY_LABELS: Readonly<Record<(typeof SEVERITY_ORDER)[number], string>> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
  NONE: "None",
};

function renderCompactScanReportSummary(input: ScanReportSummaryInput): string {
  const includeEmoji = input.includeEmoji !== false;
  const appUrl = (process.env.NEXT_PUBLIC_APP_URL || "").replace(/\/+$/, "");
  const candidates = input.allFindings ?? input.findings;
  const counts = new Map<(typeof SEVERITY_ORDER)[number], number>();
  for (const level of SEVERITY_ORDER) {
    counts.set(level, 0);
  }
  for (const finding of candidates) {
    const level = parseSeverity(finding.severity) ?? "NONE";
    counts.set(level, (counts.get(level) ?? 0) + 1);
  }

  let body = `${SECUREFLOW_COMMENT_MARKER}\n### 🛡️ SecureFlow AI Security Report\n\n`;
  body += formatScanMetadata({ commitSha: input.commitSha, scanTime: input.scanTime });

  if (input.override?.isOverridden) {
    const expiry =
      input.override.expiresAt instanceof Date
        ? input.override.expiresAt.toISOString()
        : input.override.expiresAt || "in 2 hours";
    const reason = maskFindingText(input.override.reason || "Emergency release override").replace(
      /```+/g,
      "",
    );
    body += `> ⚠️ **SECURITY GATE OVERRIDDEN** by @${input.override.actor || "authorized-user"} — ${reason} (expires ${expiry})\n\n`;
  }

  body += `⚠️ Detected **${input.totalFindings}** potential issue${input.totalFindings === 1 ? "" : "s"} matching your code policies.\n\n`;

  body += renderCriticalAttentionNotice({
    findings: input.findings,
    allFindings: input.allFindings,
    ownership: input.ownership,
    prAuthor: input.prAuthor,
    previouslyNotifiedCriticalFingerprints: input.previouslyNotifiedCriticalFingerprints,
  });

  // Severity summary table (non-zero counts)
  const nonZeroLevels = SEVERITY_ORDER.filter((level) => (counts.get(level) ?? 0) > 0);
  if (nonZeroLevels.length > 0) {
    body += `| Severity | Count |\n| --- | ---: |\n`;
    for (const level of nonZeroLevels) {
      const label = includeEmoji
        ? `${SEVERITY_EMOJI[level]} ${SEVERITY_LABELS[level]}`
        : SEVERITY_LABELS[level];
      body += `| ${label} | ${counts.get(level) ?? 0} |\n`;
    }
    body += `\n`;
  }

  // Top finding metadata only (no code snippets, diffs, or multi-line explanations)
  if (candidates.length > 0) {
    const hasRiskScores = candidates.some(
      (c) => typeof c.riskScore === "number" && Number.isFinite(c.riskScore),
    );
    let topFinding = candidates[0]!;
    if (hasRiskScores) {
      for (let i = 1; i < candidates.length; i++) {
        if (
          compareFindingsByRisk(
            candidates[i]! as RiskAssessableFinding,
            topFinding as RiskAssessableFinding,
          ) < 0
        ) {
          topFinding = candidates[i]!;
        }
      }
    } else {
      let topRank = severityRank(parseSeverity(topFinding.severity));
      for (let i = 1; i < candidates.length; i++) {
        const candidate = candidates[i]!;
        const rank = severityRank(parseSeverity(candidate.severity));
        if (rank < topRank) {
          topFinding = candidate;
          topRank = rank;
        }
      }
    }
    const cleanType = sanitizeModelCommentMarkdown(maskFindingText(topFinding.type))
      .replace(/[`\r\n]/g, "")
      .trim();
    const findingLink = topFinding.id
      ? ` ([View Finding](${appUrl}/dashboard/findings/${topFinding.id}))`
      : "";
    const riskSuffix =
      typeof topFinding.riskScore === "number" && Number.isFinite(topFinding.riskScore)
        ? ` (Risk ${Math.round(topFinding.riskScore)}/100)`
        : "";
    body += `**Top finding:** ${severityBadge(topFinding.severity, { includeEmoji })}${riskSuffix} — **${cleanType}** in ${toCodeSpan(topFinding.fileLocation)}${findingLink}\n\n`;
  }

  const conciseNotes: string[] = [];
  if (input.previouslyDismissedCount && input.previouslyDismissedCount > 0) {
    conciseNotes.push(`${input.previouslyDismissedCount} previously dismissed`);
  }
  if (input.ruleSuppressedCount && input.ruleSuppressedCount > 0) {
    conciseNotes.push(`${input.ruleSuppressedCount} suppressed by rule`);
  }
  if (input.suppressedFindings && input.suppressedFindings.length > 0) {
    conciseNotes.push(`${input.suppressedFindings.length} suppressed inline`);
  }
  if (input.rejectedSuppressions && input.rejectedSuppressions.length > 0) {
    conciseNotes.push(`${input.rejectedSuppressions.length} inline suppression(s) rejected`);
  }
  if (input.unscannedFiles && input.unscannedFiles.length > 0) {
    conciseNotes.push(`${input.unscannedFiles.length} unscanned`);
  }
  if (input.excludedFiles && input.excludedFiles.length > 0) {
    conciseNotes.push(`${input.excludedFiles.length} excluded by .secureflowignore`);
  }
  if (conciseNotes.length > 0) {
    body += `ℹ️ ${conciseNotes.join(" · ")}\n\n`;
  }

  body += `🔗 [View Full Report in Dashboard](${appUrl}/dashboard/findings)\n\n${formatSeverityGuideFooter()}\n`;
  return truncateMarkdownToBytes(
    body,
    resolveEffectiveCommentBytes(input.maxBytes),
    `${appUrl}/dashboard/findings`,
  );
}

export function renderScanReportSummary({
  findings,
  totalFindings,
  inlineCount,
  coverageNotice,
  suppressedFindings = [],
  rejectedSuppressions = [],
  previouslyDismissedCount = 0,
  ruleSuppressedCount = 0,
  commitSha,
  scanTime,
  expiredIgnoreRules = [],
  appliedPolicyScopes = [],
  activePresets = [],
  defaultSkippedCount = 0,
  budgetNotice,
  unscannedFiles = [],
  excludedFiles = [],
  override,
  ownership,
  prAuthor,
  allFindings,
  previouslyNotifiedCriticalFingerprints,
  commentFormat,
  maxBytes,
  includeEmoji = true,
}: ScanReportSummaryInput): string {
  if (normalizePrCommentFormat(commentFormat) === "compact") {
    return renderCompactScanReportSummary({
      findings,
      totalFindings,
      inlineCount,
      coverageNotice,
      suppressedFindings,
      rejectedSuppressions,
      previouslyDismissedCount,
      ruleSuppressedCount,
      commitSha,
      scanTime,
      expiredIgnoreRules,
      appliedPolicyScopes,
      activePresets,
      defaultSkippedCount,
      budgetNotice,
      unscannedFiles,
      excludedFiles,
      override,
      ownership,
      prAuthor,
      allFindings,
      previouslyNotifiedCriticalFingerprints,
      commentFormat,
      maxBytes,
      includeEmoji,
    });
  }
  const appUrl = (process.env.NEXT_PUBLIC_APP_URL || "").replace(/\/+$/, "");
  const dashboardUrl = `${appUrl}/dashboard/findings`;
  const effectiveMaxBytes = resolveEffectiveCommentBytes(maxBytes);
  let body = `${SECUREFLOW_COMMENT_MARKER}\n### 🛡️ SecureFlow AI Security Report\n\n`;

  body += formatScanMetadata({ commitSha, scanTime });

  if (budgetNotice) {
    body += `${budgetNotice}\n\n`;
  }

  if (override?.isOverridden) {
    const expiry =
      override.expiresAt instanceof Date
        ? override.expiresAt.toISOString()
        : override.expiresAt || "in 2 hours";
    const reason = maskFindingText(override.reason || "Emergency release override");
    body += `> ⚠️ **SECURITY GATE OVERRIDDEN** by @${override.actor || "authorized-user"}\n> **Reason:** ${reason}\n> **Expires:** ${expiry}\n\n`;
  }

  body += `⚠️ Detected **${totalFindings}** potential issues matching your code policies. Please review them before merging.\n\n`;

  body += renderCriticalAttentionNotice({
    findings,
    allFindings,
    ownership,
    prAuthor,
    previouslyNotifiedCriticalFingerprints,
  });

  body += renderUnscannedFilesSection(unscannedFiles);
  body += renderExcludedFilesSection(excludedFiles);

  if (defaultSkippedCount > 0) {
    body += `ℹ️ **${defaultSkippedCount} file${defaultSkippedCount === 1 ? "" : "s"}** skipped by default ignore patterns.\n\n`;
  }

  if (appliedPolicyScopes && appliedPolicyScopes.length > 0) {
    body += `### 📁 Policy Scopes Applied (${appliedPolicyScopes.length})\n\n`;
    for (const scope of appliedPolicyScopes) {
      const pathGlobs = scope.paths.map((p) => `\`${p}\``).join(", ");
      const count = scope.fileCount ?? scope.matchedFiles?.length ?? 0;
      const countText = count > 0 ? ` (${count} file${count === 1 ? "" : "s"})` : "";
      const parts: string[] = [];
      if (scope.enable && scope.enable.length > 0) {
        parts.push(`Enabled **${scope.enable.join("**, **")}**`);
      }
      if (scope.disable && scope.disable.length > 0) {
        parts.push(`Disabled **${scope.disable.join("**, **")}**`);
      }
      body += `- ${pathGlobs}: ${parts.join("; ")}${countText}\n`;
    }
    body += `\n`;
  }

  if (activePresets && activePresets.length > 0) {
    body += `### 🧩 Active Framework Presets (${activePresets.length})\n\n`;
    for (const preset of activePresets) {
      body += `- **${preset.name}** (\`${preset.id}\` — ${preset.framework})\n`;
    }
    body += `\n`;
  }

  if (previouslyDismissedCount > 0) {
    body += `🛡️ **${previouslyDismissedCount} previously dismissed** finding(s) were suppressed for this repository.\n\n`;
  }

  if (ruleSuppressedCount > 0) {
    body += `🛡️ **${ruleSuppressedCount}** finding(s) were suppressed by installation suppression rule(s).\n\n`;
  }

  if (coverageNotice) {
    body += `${coverageNotice}\n\n`;
  }

  if (inlineCount > 0 && findings.length < totalFindings) {
    body += `📍 **${inlineCount}** finding(s) are annotated inline on the exact changed lines below.\n\n`;
  }

  if (ownership) body += renderOwnershipSummary(findings, ownership);

  const inlineSections = renderInlineSuppressionsSection(suppressedFindings, rejectedSuppressions);
  body += inlineSections.summaryNotes;

  let footer = inlineSections.footerSections;

  if (expiredIgnoreRules.length > 0) {
    footer += `### ⚠️ Expired Ignore Rules (${expiredIgnoreRules.length})\n\n`;
    for (const rule of expiredIgnoreRules) {
      const reasonText = rule.reason ? ` — reason: ${rule.reason}` : "";
      footer += `- ⚠️ ignore rule \`${rule.pattern}\` expired on ${rule.expires}${reasonText}\n`;
    }
    footer += `\n`;
  }

  const hasRiskScores = findings.some(
    (f) => typeof f.riskScore === "number" && Number.isFinite(f.riskScore),
  );
  const orderedFindings = hasRiskScores
    ? findings
        .map((f, index) => ({ f, index }))
        .sort(
          (a, b) =>
            compareFindingsByRisk(a.f as RiskAssessableFinding, b.f as RiskAssessableFinding) ||
            a.index - b.index,
        )
        .map((entry) => entry.f)
    : [...findings].sort(
        (a, b) => severityRank(parseSeverity(a.severity)) - severityRank(parseSeverity(b.severity)),
      );
  footer += `\n${formatSeverityGuideFooter()}\n`;
  const findingBlocks = orderedFindings.map((f) =>
    renderFindingBlock(f, appUrl, ownership, includeEmoji),
  );

  // Fast path: when header + all findings + footer fit within the safe budget,
  // return the exact comment without adding any truncation notice.
  const fullBody = body + findingBlocks.join("") + footer;
  if (Buffer.byteLength(fullBody, "utf8") <= effectiveMaxBytes) {
    return fullBody;
  }

  // Over limit: keep the summary header and highest-severity findings first, measuring
  // exact UTF-8 byte length including the omission notice, dashboard link, and footer.
  const footerBytes = Buffer.byteLength(footer, "utf8");
  let currentBytes = Buffer.byteLength(body, "utf8");
  let includedCount = 0;

  for (let i = 0; i < findingBlocks.length; i++) {
    const block = findingBlocks[i]!;
    const blockBytes = Buffer.byteLength(block, "utf8");
    const remainingAfterThis = findingBlocks.length - (i + 1);
    const noticeBytes =
      remainingAfterThis > 0
        ? Buffer.byteLength(buildTruncationNotice(remainingAfterThis, dashboardUrl), "utf8")
        : 0;

    if (currentBytes + blockBytes + noticeBytes + footerBytes > effectiveMaxBytes) {
      break;
    }

    body += block;
    currentBytes += blockBytes;
    includedCount = i + 1;
  }

  const omittedCount = findingBlocks.length - includedCount;
  if (omittedCount > 0) {
    body += buildTruncationNotice(omittedCount, dashboardUrl);
  }

  body += footer;

  return truncateMarkdownToBytes(body, effectiveMaxBytes, dashboardUrl);
}

export async function renderScanReportWithBaseOwners(
  client: CodeOwnersClient,
  base: CodeOwnersBase,
  input: ScanReportSummaryInput,
  inlinePaths: readonly string[],
): Promise<string> {
  const rules = await loadBaseCodeOwners(client, base);
  if (!rules) return renderScanReportSummary(input);

  const paths = new Set([
    ...input.findings.map((finding) => finding.fileLocation),
    ...(input.allFindings ?? []).map((finding) => finding.fileLocation),
    ...inlinePaths,
  ]);
  const byPath = new Map([...paths].map((path) => [path, ownersForPath(rules, path)]));
  const annotated = renderScanReportSummary({ ...input, ownership: { byPath, inlinePaths } });
  const effectiveLimit = resolveEffectiveCommentBytes(input.maxBytes);
  // Keep the existing report usable if the optional labels exceed the safe budget or forced truncation.
  if (Buffer.byteLength(annotated, "utf8") > effectiveLimit) {
    return renderScanReportSummary(input);
  }
  if (annotated.includes("truncated to stay within GitHub")) {
    const baseline = renderScanReportSummary(input);
    if (!baseline.includes("truncated to stay within GitHub")) {
      return baseline;
    }
  }
  return annotated;
}
