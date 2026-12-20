/**
 * Opt-in Git History Secret Scanner (#2145).
 *
 * Scans added lines across git commit history using SecureFlow's existing
 * secret detectors so secrets committed and later deleted are still caught,
 * reported with masked values, and flagged for immediate rotation.
 */

import { execFileSync } from "child_process";
import { isGitRepository, GitError } from "./git.js";
import {
  KNOWN_SECRET_RULES,
  REDACTION_PLACEHOLDER,
  looksLikeCredential,
  maskSecrets,
  type MaskRule,
} from "./secret-masker.js";
import { findSecretLogging, shouldScanFile, type Severity } from "./scanner.js";
import { scanContentWithCustomRule, type CompiledCustomRule } from "./custom-rules.js";
import { formatCliHistoryRewriteGuidance } from "./history-rewrite.js";

export const DEFAULT_MAX_COMMITS = 500;
const COMMIT_BATCH_SIZE = 25;
const MAX_GIT_HISTORY_BUFFER = 32 * 1024 * 1024;
const MAX_TOTAL_HISTORY_DIFF_BYTES = 50 * 1024 * 1024;
const MAX_MASKED_LINE_LENGTH = 300;
const COMMIT_MARKER = "__SECUREFLOW_COMMIT__";
const ROTATE_RECOMMENDATION =
  "Rotate this secret immediately; removing it in a later commit does not revoke it from git history.";

const PRIVATE_KEY_BEGIN_REGEX = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/;
const ENTROPY_TOKEN_REGEX = /[A-Za-z0-9+=_-]{20,}/g;

const CRITICAL_RULE_IDS = new Set<string>([
  "aws-access-key-id",
  "aws-secret-access-key",
  "private-key-header",
  "stripe",
  "github-token",
  "github-fine-grained",
]);

export interface HistoryCommitMeta {
  hash: string;
  date: string;
}

export interface HistoryFinding {
  commit: string;
  shortCommit: string;
  date: string;
  file: string;
  line: number;
  ruleId: string;
  severity: Severity;
  maskedLine: string;
  recommendation: string;
}

export interface HistoryScanOptions {
  cwd?: string | undefined;
  maxCommits?: number | undefined;
  customIgnores?: RegExp[] | undefined;
  customRules?: CompiledCustomRule[] | undefined;
  maxTotalDiffBytes?: number | undefined;
}

export interface HistoryScanResult {
  findings: HistoryFinding[];
  commitsScanned: number;
  maxCommits: number;
  truncated: boolean;
  notices: string[];
}

function runGit(args: string[], cwd?: string): string {
  return execFileSync("git", args, {
    encoding: "utf-8",
    maxBuffer: MAX_GIT_HISTORY_BUFFER,
    cwd,
    stdio: ["pipe", "pipe", "pipe"],
  });
}

function hasAnyCommits(cwd?: string): boolean {
  try {
    runGit(["rev-parse", "--verify", "HEAD"], cwd);
    return true;
  } catch {
    return false;
  }
}

function ruleSeverity(ruleId: string): Severity {
  return CRITICAL_RULE_IDS.has(ruleId) ? "CRITICAL" : "HIGH";
}

function applyMaskRule(rule: MaskRule, text: string): string {
  const flags = rule.pattern.flags.includes("g") ? rule.pattern.flags : `${rule.pattern.flags}g`;
  const regex = new RegExp(rule.pattern.source, flags);
  return rule.replace
    ? text.replace(regex, rule.replace as (substring: string, ...args: unknown[]) => string)
    : text.replace(regex, REDACTION_PLACEHOLDER);
}

function sanitizeLine(rawLine: string, extraPatternsToRedact: string[] = []): string {
  let masked = maskSecrets(rawLine.trim());
  for (const rawSecret of extraPatternsToRedact) {
    if (rawSecret && masked.includes(rawSecret)) {
      masked = masked.split(rawSecret).join(REDACTION_PLACEHOLDER);
    }
  }
  if (PRIVATE_KEY_BEGIN_REGEX.test(masked)) {
    masked = masked.replace(PRIVATE_KEY_BEGIN_REGEX, `${REDACTION_PLACEHOLDER} PRIVATE KEY`);
  }
  if (masked.length > MAX_MASKED_LINE_LENGTH) {
    return `${masked.slice(0, MAX_MASKED_LINE_LENGTH)}...`;
  }
  return masked;
}

/**
 * Scans a single added line from a git commit diff using SecureFlow's
 * existing secret detectors, returning findings with all secrets masked.
 */
export function scanAddedLineForSecrets(
  filePath: string,
  lineContent: string,
  lineNumber: number,
  commit: HistoryCommitMeta,
  customRules?: CompiledCustomRule[],
): HistoryFinding[] {
  if (!lineContent || lineContent.trim().length === 0) {
    return [];
  }

  const findings: HistoryFinding[] = [];
  const seenRules = new Set<string>();
  const shortCommit = commit.hash.slice(0, 7);

  const pushFinding = (
    ruleId: string,
    severity: Severity,
    extraSecretsToRedact: string[] = [],
  ): void => {
    if (seenRules.has(ruleId)) return;
    seenRules.add(ruleId);
    findings.push({
      commit: commit.hash,
      shortCommit,
      date: commit.date,
      file: filePath,
      line: lineNumber,
      ruleId,
      severity,
      maskedLine: sanitizeLine(lineContent, extraSecretsToRedact),
      recommendation: ROTATE_RECOMMENDATION,
    });
  };

  // 1. Known secret patterns (API keys, cloud keys, tokens, secret assignments)
  let matchedKnownPattern = false;
  for (const rule of KNOWN_SECRET_RULES) {
    const afterMask = applyMaskRule(rule, lineContent);
    if (afterMask !== lineContent) {
      matchedKnownPattern = true;
      pushFinding(rule.id, ruleSeverity(rule.id));
    }
  }

  // 2. Single-line private key header (since full PEM blocks span multiple lines)
  const pkMatch = PRIVATE_KEY_BEGIN_REGEX.exec(lineContent);
  if (pkMatch) {
    matchedKnownPattern = true;
    pushFinding("private-key-header", "CRITICAL", [pkMatch[0]]);
  }

  // 3. Console secret logging detector
  const secretLogs = findSecretLogging(lineContent);
  if (secretLogs.length > 0) {
    pushFinding("console-secret-logging", "HIGH");
  }

  // 4. High-entropy credential detector (when no specific known pattern matched)
  if (!matchedKnownPattern) {
    ENTROPY_TOKEN_REGEX.lastIndex = 0;
    let tokenMatch: RegExpExecArray | null;
    while ((tokenMatch = ENTROPY_TOKEN_REGEX.exec(lineContent)) !== null) {
      const candidate = tokenMatch[0];
      if (looksLikeCredential(candidate)) {
        pushFinding("high-entropy-secret", "HIGH", [candidate]);
        break;
      }
    }
  }

  // 5. Custom rules (if configured)
  if (customRules && customRules.length > 0) {
    for (const rule of customRules) {
      const customResult = scanContentWithCustomRule(filePath, lineContent, rule);
      if (customResult.violations.length > 0) {
        pushFinding(rule.id, rule.severity);
      }
    }
  }

  return findings;
}

/**
 * Parses `git log -p -U0` output formatted with `COMMIT_MARKER` headers and
 * scans every added line (`+...`) with `scanAddedLineForSecrets`.
 */
export function parseAndScanGitHistoryDiff(
  diffOutput: string,
  options?: {
    customIgnores?: RegExp[] | undefined;
    customRules?: CompiledCustomRule[] | undefined;
  },
): HistoryFinding[] {
  if (!diffOutput) return [];

  const findings: HistoryFinding[] = [];
  const lines = diffOutput.split(/\r?\n/);

  let currentCommit: HistoryCommitMeta | null = null;
  let currentFile: string | null = null;
  let scanCurrentFile = false;
  let currentLineNumber = 0;

  for (const line of lines) {
    if (line.startsWith(COMMIT_MARKER)) {
      const payload = line.slice(COMMIT_MARKER.length);
      const sepIdx = payload.indexOf("\u0000");
      const hash = sepIdx !== -1 ? payload.slice(0, sepIdx).trim() : payload.trim();
      const date = sepIdx !== -1 ? payload.slice(sepIdx + 1).trim() : "";
      currentCommit = { hash, date };
      currentFile = null;
      scanCurrentFile = false;
      currentLineNumber = 0;
      continue;
    }

    if (line.startsWith("diff --git ")) {
      currentFile = null;
      scanCurrentFile = false;
      currentLineNumber = 0;
      continue;
    }

    if (line.startsWith("+++ ")) {
      const target = line.slice(4).trim();
      if (target === "/dev/null") {
        currentFile = null;
        scanCurrentFile = false;
      } else {
        currentFile = target.startsWith("b/") ? target.slice(2) : target;
        scanCurrentFile = shouldScanFile(currentFile, undefined, options?.customIgnores);
      }
      continue;
    }

    if (line.startsWith("--- ") || line.startsWith("Binary files ")) {
      continue;
    }

    if (line.startsWith("@@ ")) {
      const match = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
      if (match) {
        currentLineNumber = parseInt(match[1]!, 10);
      }
      continue;
    }

    if (line.startsWith("+") && currentCommit && currentFile && scanCurrentFile) {
      const addedContent = line.slice(1);
      const lineFindings = scanAddedLineForSecrets(
        currentFile,
        addedContent,
        currentLineNumber,
        currentCommit,
        options?.customRules,
      );
      if (lineFindings.length > 0) {
        findings.push(...lineFindings);
      }
      currentLineNumber += 1;
    }
  }

  return findings;
}

/**
 * Lists up to `maxCommits + 1` commits from HEAD so the caller can detect
 * whether history exceeds `maxCommits`.
 */
function listHistoryCommits(maxCommits: number, cwd?: string): HistoryCommitMeta[] {
  const output = runGit(
    ["-c", "core.quotePath=false", "log", "-n", String(maxCommits + 1), "--format=%H%x00%aI"],
    cwd,
  );
  const commits: HistoryCommitMeta[] = [];
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const sepIdx = line.indexOf("\u0000");
    if (sepIdx === -1) continue;
    const hash = line.slice(0, sepIdx).trim();
    const date = line.slice(sepIdx + 1).trim();
    if (hash) {
      commits.push({ hash, date });
    }
  }
  return commits;
}

function fetchCommitsDiff(hashes: string[], cwd?: string): string {
  return runGit(
    [
      "-c",
      "core.quotePath=false",
      "log",
      "--no-walk",
      "--no-color",
      "--root",
      "-p",
      "-U0",
      "--diff-filter=ACMR",
      `--format=${COMMIT_MARKER}%H%x00%aI`,
      ...hashes,
    ],
    cwd,
  );
}

/**
 * Scans git commit history for secrets introduced in added lines (even if
 * removed in later commits). Respects `--max-commits` and stops gracefully
 * with a clear notice on very large histories.
 */
export function scanGitHistory(options: HistoryScanOptions = {}): HistoryScanResult {
  const cwd = options.cwd;
  const maxCommits = options.maxCommits ?? DEFAULT_MAX_COMMITS;
  const maxTotalDiffBytes = options.maxTotalDiffBytes ?? MAX_TOTAL_HISTORY_DIFF_BYTES;

  if (!isGitRepository(cwd)) {
    throw new GitError("Not a git repository (or git is not on PATH).");
  }

  if (!hasAnyCommits(cwd)) {
    return {
      findings: [],
      commitsScanned: 0,
      maxCommits,
      truncated: false,
      notices: ["Repository has no commits yet; nothing to scan in git history."],
    };
  }

  const allListed = listHistoryCommits(maxCommits, cwd);
  const truncatedByLimit = allListed.length > maxCommits;
  const commitsToScan = truncatedByLimit ? allListed.slice(0, maxCommits) : allListed;

  const findings: HistoryFinding[] = [];
  const notices: string[] = [];
  let commitsScanned = 0;
  let totalDiffBytes = 0;
  let truncatedByVolume = false;

  for (let i = 0; i < commitsToScan.length; i += COMMIT_BATCH_SIZE) {
    const batch = commitsToScan.slice(i, i + COMMIT_BATCH_SIZE);
    const batchHashes = batch.map((c) => c.hash);

    try {
      const diffOutput = fetchCommitsDiff(batchHashes, cwd);
      const batchBytes = Buffer.byteLength(diffOutput, "utf-8");
      totalDiffBytes += batchBytes;

      const batchFindings = parseAndScanGitHistoryDiff(diffOutput, {
        customIgnores: options.customIgnores,
        customRules: options.customRules,
      });
      findings.push(...batchFindings);
      commitsScanned += batch.length;

      if (totalDiffBytes >= maxTotalDiffBytes && i + COMMIT_BATCH_SIZE < commitsToScan.length) {
        truncatedByVolume = true;
        notices.push(
          `Stopped gracefully after scanning ${commitsScanned} commit(s) because diff volume exceeded ${Math.round(maxTotalDiffBytes / (1024 * 1024))}MB. Pass --max-commits <n> to scan a smaller range.`,
        );
        break;
      }
    } catch {
      // Fallback: inspect commits individually so a single huge commit doesn't abort the whole scan
      for (const commit of batch) {
        try {
          const singleDiff = fetchCommitsDiff([commit.hash], cwd);
          totalDiffBytes += Buffer.byteLength(singleDiff, "utf-8");
          const singleFindings = parseAndScanGitHistoryDiff(singleDiff, {
            customIgnores: options.customIgnores,
            customRules: options.customRules,
          });
          findings.push(...singleFindings);
          commitsScanned += 1;
        } catch {
          commitsScanned += 1;
          notices.push(
            `Skipped oversized diff in commit ${commit.hash.slice(0, 7)} (${commit.date}) to keep scan within safe memory limits.`,
          );
        }

        if (totalDiffBytes >= maxTotalDiffBytes) {
          truncatedByVolume = true;
          notices.push(
            `Stopped gracefully after scanning ${commitsScanned} commit(s) because diff volume exceeded ${Math.round(maxTotalDiffBytes / (1024 * 1024))}MB. Pass --max-commits <n> to scan a smaller range.`,
          );
          break;
        }
      }
      if (truncatedByVolume) break;
    }
  }

  if (truncatedByLimit && !truncatedByVolume) {
    notices.push(
      `Stopped gracefully after scanning ${commitsScanned} commit(s) (--max-commits=${maxCommits}). Older commits were not scanned; pass --max-commits <n> to scan further back.`,
    );
  }

  return {
    findings,
    commitsScanned,
    maxCommits,
    truncated: truncatedByLimit || truncatedByVolume,
    notices,
  };
}

/**
 * Formats git history scan results for terminal output.
 * All secrets in findings are already masked.
 */
export function formatHistoryReport(
  result: HistoryScanResult,
  options: { quiet?: boolean } = {},
): string {
  const lines: string[] = [];

  if (result.findings.length === 0) {
    if (!options.quiet) {
      lines.push(
        `✨ No secrets detected in git history (${result.commitsScanned} commit(s) scanned).`,
      );
    }
  } else {
    for (const f of result.findings) {
      lines.push(`🚨 [SecureFlow History] Secret detected in commit ${f.shortCommit}`);
      lines.push(`   Commit: ${f.commit}`);
      lines.push(`   Date:   ${f.date}`);
      lines.push(`   File:   ${f.file}:${f.line}`);
      lines.push(`   Rule:   ${f.ruleId} (${f.severity})`);
      lines.push(`   Line:   ${f.maskedLine}`);
      lines.push(`   Action: ${f.recommendation}`);
      lines.push("");
    }
  }

  for (const notice of result.notices) {
    lines.push(`ℹ️  [SecureFlow] ${notice}`);
  }

  if (result.findings.length > 0) {
    lines.push(
      `❌ SecureFlow history scan found ${result.findings.length} secret(s) across ${result.commitsScanned} commit(s). Rotate all exposed credentials immediately.`,
    );
    const leakedFiles = [...new Set(result.findings.map((f) => f.file))];
    lines.push(formatCliHistoryRewriteGuidance(leakedFiles));
  } else {
    lines.push(`✅ SecureFlow history scan passed (${result.commitsScanned} commit(s) scanned).`);
  }

  return lines.join("\n");
}
