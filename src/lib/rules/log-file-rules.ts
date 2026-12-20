/**
 * Deterministic Committed Log & Debug Output Secret Scanner (#2998)
 *
 * Scans accidentally committed `*.log` and common debug output files
 * (`npm-debug.log`, `yarn-error.log`, `yarn-debug.log`, `pnpm-debug.log`,
 * `lerna-debug.log`, `composer-debug.log`, `pip-log.txt`) for:
 *
 *  1. General secrets via `detectSecretsInAddedLines` (API keys, tokens, etc.)
 *  2. HTTP `Authorization` headers (`Bearer`, `Basic`, `Token`, `ApiKey`, etc.)
 *  3. HTTP `Cookie` / `Set-Cookie` headers with session values
 *  4. Database / broker connection strings with embedded credentials
 *
 * Safety & Performance Controls:
 *  - Masks exposed secret values in reported snippets and descriptions
 *  - Recommends removing the committed log and adding a `.gitignore` entry
 *  - Samples very large logs within configurable byte/line caps and records a
 *    skipped/sampled notice instead of stalling or crashing on multi-MB logs
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import {
  detectSecretsInAddedLines,
  isPlaceholder,
  maskSecretValue,
} from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const LOG_FILE_RULE_IDS = {
  LOG_SECRET_EXPOSURE: "SEC_LOG_SECRET_EXPOSURE",
} as const;

export type LogFileRuleId = (typeof LOG_FILE_RULE_IDS)[keyof typeof LOG_FILE_RULE_IDS];

export const DEFAULT_MAX_LOG_BYTES = 128 * 1024; // 128 KiB
export const DEFAULT_MAX_LOG_SAMPLE_LINES = 2000;

export interface LogFileRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
  /** Maximum byte budget per log file before head/tail sampling kicks in. */
  maxLogBytes?: number;
  /** Maximum number of lines to inspect per log file before sampling kicks in. */
  maxSampleLines?: number;
}

export interface SkippedLogRecord {
  filename: string;
  reason: "sampled-oversized-log";
  totalBytes: number;
  sampledBytes: number;
  skippedBytes: number;
  totalLines: number;
  sampledLines: number;
  skippedLines: number;
  notice: string;
}

export interface LogFileScanResult {
  findings: ScanFinding[];
  skippedLogs: SkippedLogRecord[];
}

interface NumberedLine {
  number: number;
  content: string;
}

const EXACT_DEBUG_LOG_NAMES = new Set([
  "npm-debug.log",
  "yarn-error.log",
  "yarn-debug.log",
  "pnpm-debug.log",
  "lerna-debug.log",
  "composer-debug.log",
  "pip-log.txt",
]);

const DEBUG_LOG_PREFIX_PATTERNS: readonly RegExp[] = [
  /^npm-debug\.log(?:\.\d+)?$/i,
  /^yarn-error\.log(?:\.\d+)?$/i,
  /^yarn-debug\.log(?:\.\d+)?$/i,
  /^pnpm-debug\.log(?:\.\d+)?$/i,
  /^lerna-debug\.log(?:\.\d+)?$/i,
  /^hs_err_pid\d+\.log$/i,
  /^replay_pid\d+\.log$/i,
];

const ALREADY_MASKED_OR_REDACTED_RE =
  /^(?:\[?(?:REDACTED|MASKED|HIDDEN|FILTERED|OMITTED|SECRET)\]?|\*{3,}|x{4,}|<[^>\r\n]+>|\$\{[^}\r\n]+\})$/i;

const AUTH_HEADER_RE =
  /\bAuthorization["']?\s*[:=]\s*["']?(Bearer|Basic|Token|ApiKey|Api-Key|Digest|OAuth)\s+([^\s"',;\r\n]{6,})/gi;

const COOKIE_HEADER_RE = /\b(?:Set-Cookie|Cookie)["']?\s*[:=]\s*["']?([^"\r\n]{6,})/gi;

const URI_CREDENTIALS_RE =
  /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|cockroachdb|clickhouse):\/\/[^:\s/"']+:([^@\s/"']+)@[^\s"'`<>]+)/gi;

const CONN_STRING_PASSWORD_RE = /(?:^|[;\s])(?:Password|Pwd)\s*=\s*([^;\s"'\r\n]{4,})/gi;

export function isLogOrDebugFile(filename: string): boolean {
  if (!filename || typeof filename !== "string") return false;
  const trimmed = filename.trim();
  const base = path.posix.basename(trimmed.replace(/\\/g, "/")).toLowerCase();
  if (!base) return false;
  if (EXACT_DEBUG_LOG_NAMES.has(base)) return true;
  if (DEBUG_LOG_PREFIX_PATTERNS.some((re) => re.test(base))) return true;
  if (base.endsWith(".log") || /\.log\.\d+$/i.test(base)) return true;
  return false;
}

function buildGitignoreSuggestion(filename: string): string {
  const base = path.posix.basename(filename.replace(/\\/g, "/"));
  const lowerBase = base.toLowerCase();
  const specificEntry = lowerBase.startsWith("npm-debug.log")
    ? "npm-debug.log*"
    : lowerBase.startsWith("yarn-error.log")
      ? "yarn-error.log*"
      : lowerBase.startsWith("yarn-debug.log")
        ? "yarn-debug.log*"
        : lowerBase.startsWith("pnpm-debug.log")
          ? "pnpm-debug.log*"
          : lowerBase === "pip-log.txt"
            ? "pip-log.txt"
            : "*.log";

  const entries = Array.from(new Set(["*.log", specificEntry]));
  return [
    `1. Remove the committed log file from Git index:`,
    `   \`\`\`bash`,
    `   git rm --cached ${filename}`,
    `   \`\`\``,
    `2. Add it to your \`.gitignore\` so debug/runtime logs are never committed again:`,
    `   \`\`\`gitignore`,
    ...entries.map((entry) => `   ${entry}`),
    `   \`\`\``,
    `3. Rotate any credentials, bearer tokens, session cookies, or database passwords present in the log.`,
  ].join("\n");
}

function extractLogLines(file: FileChange): { lines: NumberedLine[]; totalBytes: number } {
  const hasFullContent = typeof file.content === "string" && file.content.length > 0;
  if (hasFullContent) {
    const raw = file.content!.replace(/\r\n/g, "\n");
    const split = raw.split("\n");
    return {
      lines: split.map((content, idx) => ({ number: idx + 1, content })),
      totalBytes: Buffer.byteLength(raw, "utf8"),
    };
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) {
    return { lines: [], totalBytes: 0 };
  }

  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      const added = parsed.lines.filter((l) => l.kind === "added");
      if (added.length > 0) {
        const mapped = added.map((l) => ({ number: l.number, content: l.content }));
        const joined = mapped.map((l) => l.content).join("\n");
        return {
          lines: mapped,
          totalBytes: Buffer.byteLength(joined, "utf8"),
        };
      }
    } catch {
      // Fall through to plain line splitting
    }
  }

  const normalized = patch.replace(/\r\n/g, "\n");
  const split = normalized.split("\n");
  return {
    lines: split.map((content, idx) => ({ number: idx + 1, content })),
    totalBytes: Buffer.byteLength(normalized, "utf8"),
  };
}

function sampleOversizedLines(
  lines: readonly NumberedLine[],
  totalBytes: number,
  filename: string,
  maxLogBytes: number,
  maxSampleLines: number,
): { sampled: NumberedLine[]; skippedRecord: SkippedLogRecord | null } {
  if (totalBytes <= maxLogBytes && lines.length <= maxSampleLines) {
    return { sampled: [...lines], skippedRecord: null };
  }

  // Head + tail sampling preserving original line numbers and respecting both
  // line and byte caps.
  const halfLineBudget = Math.max(1, Math.floor(maxSampleLines / 2));
  const halfByteBudget = Math.max(256, Math.floor(maxLogBytes / 2));

  const head: NumberedLine[] = [];
  let headBytes = 0;
  for (let i = 0; i < lines.length && head.length < halfLineBudget; i++) {
    const lineBytes = Buffer.byteLength(lines[i]!.content, "utf8") + 1;
    if (head.length > 0 && headBytes + lineBytes > halfByteBudget) break;
    head.push(lines[i]!);
    headBytes += lineBytes;
  }

  const tail: NumberedLine[] = [];
  let tailBytes = 0;
  const minTailIdx = head.length;
  for (let i = lines.length - 1; i >= minTailIdx && tail.length < halfLineBudget; i--) {
    const lineBytes = Buffer.byteLength(lines[i]!.content, "utf8") + 1;
    if (tail.length > 0 && tailBytes + lineBytes > halfByteBudget) break;
    tail.unshift(lines[i]!);
    tailBytes += lineBytes;
  }

  const sampled = [...head, ...tail];
  const sampledBytes = headBytes + tailBytes;
  const skippedLines = Math.max(0, lines.length - sampled.length);
  const skippedBytes = Math.max(0, totalBytes - sampledBytes);

  const notice = `Log file "${filename}" exceeded size cap (${totalBytes} bytes / ${lines.length} lines); sampled head and tail (${sampled.length} lines inspected, ${skippedLines} lines / ${skippedBytes} bytes skipped).`;

  return {
    sampled,
    skippedRecord: {
      filename,
      reason: "sampled-oversized-log",
      totalBytes,
      sampledBytes,
      skippedBytes,
      totalLines: lines.length,
      sampledLines: sampled.length,
      skippedLines,
      notice,
    },
  };
}

function isIgnorableLogValue(value: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length < 4) return true;
  if (ALREADY_MASKED_OR_REDACTED_RE.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

function hasRealCookieSecret(rawCookie: string, customPlaceholders: readonly string[]): boolean {
  const pairs = rawCookie.split(";").map((part) => part.trim());
  for (const pair of pairs) {
    const eqIdx = pair.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = pair.slice(0, eqIdx).trim().toLowerCase();
    // Skip non-credential cookie attributes when inspecting Set-Cookie headers
    if (
      key === "path" ||
      key === "domain" ||
      key === "expires" ||
      key === "max-age" ||
      key === "samesite"
    ) {
      continue;
    }
    const val = pair.slice(eqIdx + 1).trim();
    if (!isIgnorableLogValue(val, customPlaceholders)) {
      return true;
    }
  }
  return false;
}

function maskCookieHeader(rawCookie: string): string {
  return rawCookie
    .split(";")
    .map((part) => {
      const eqIdx = part.indexOf("=");
      if (eqIdx <= 0) return part.trim();
      const k = part.slice(0, eqIdx).trim();
      const lowerK = k.toLowerCase();
      if (
        lowerK === "path" ||
        lowerK === "domain" ||
        lowerK === "expires" ||
        lowerK === "max-age" ||
        lowerK === "samesite"
      ) {
        return `${k}=${part.slice(eqIdx + 1).trim()}`;
      }
      const v = part.slice(eqIdx + 1).trim();
      return `${k}=${v.length > 0 ? maskSecretValue(v) : ""}`;
    })
    .join("; ");
}

/**
 * Inspects added/changed `*.log` and common debug log files (`npm-debug.log`,
 * `yarn-error.log`, etc.) for secrets, authorization headers, cookies, and
 * connection strings, returning findings with `.gitignore` guidance and a
 * `skippedLogs` summary when large logs are sampled (#2998).
 */
export function inspectLogFiles(
  fileChanges: readonly FileChange[],
  options: LogFileRuleOptions = {},
): LogFileScanResult {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "logFiles",
  );
  if (filter.familyDisabled || filter.isRuleDisabled(LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE)) {
    return { findings: [], skippedLogs: [] };
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const maxLogBytes =
    typeof options.maxLogBytes === "number" && options.maxLogBytes > 0
      ? options.maxLogBytes
      : DEFAULT_MAX_LOG_BYTES;
  const maxSampleLines =
    typeof options.maxSampleLines === "number" && options.maxSampleLines > 0
      ? options.maxSampleLines
      : DEFAULT_MAX_LOG_SAMPLE_LINES;

  const findings: ScanFinding[] = [];
  const skippedLogs: SkippedLogRecord[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    if (!isLogOrDebugFile(file.filename)) continue;

    const { lines, totalBytes } = extractLogLines(file);
    if (lines.length === 0) continue;

    const { sampled, skippedRecord } = sampleOversizedLines(
      lines,
      totalBytes,
      file.filename,
      maxLogBytes,
      maxSampleLines,
    );
    if (skippedRecord) {
      skippedLogs.push(skippedRecord);
    }

    const gitignoreGuide = buildGitignoreSuggestion(file.filename);
    const sampledNote = skippedRecord ? `\n\n> ℹ️ ${skippedRecord.notice}` : "";

    const pushLogFinding = (params: {
      lineNumber: number;
      severity: Severity;
      kindLabel: string;
      safeSnippet: string;
    }) => {
      const dedupKey = `${file.filename}:${params.lineNumber}`;
      if (seenKeys.has(dedupKey)) return;
      seenKeys.add(dedupKey);

      const remediation = `${gitignoreGuide}${sampledNote}`;
      const standardFp = computeFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE}:${params.safeSnippet}`,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE}:${params.safeSnippet}`,
      );

      findings.push({
        type: "Secret",
        severity: params.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic log file secret rule: ${LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE}`,
        fileLocation: file.filename,
        lineStart: params.lineNumber,
        lineEnd: params.lineNumber,
        codeSnippet: maskFindingText(params.safeSnippet),
        description: `[${LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE}] (CWE-532) ${params.kindLabel} found in committed log file \`${file.filename}\` at line ${params.lineNumber}. Committed log files leak runtime headers, credentials, and connection details.\n\n${remediation}`,
        remediation,
        guidance: remediation,
        cwe: "CWE-532",
        matchedSignatures: [LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE],
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      });
    };

    // 1. Run shared secret pre-detector on sampled lines first
    const sharedFindings = detectSecretsInAddedLines(
      file.filename,
      sampled,
      [...customPlaceholders],
      repositoryId,
    );
    for (const sf of sharedFindings) {
      const lineNum = sf.lineStart ?? 1;
      const remediation = `${gitignoreGuide}${sampledNote}`;
      const snippet = maskFindingText(sf.codeSnippet || "");
      seenKeys.add(`${file.filename}:${lineNum}`);

      findings.push({
        ...sf,
        type: "Secret",
        confidence: "HIGH",
        confidenceReason: `Deterministic log file secret rule: ${LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE}`,
        codeSnippet: snippet,
        description: `[${LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE}] (CWE-532) ${sf.description} Add \`${file.filename}\` to \`.gitignore\` and rotate exposed credentials.${sampledNote}`,
        remediation,
        guidance: remediation,
        cwe: "CWE-532",
        matchedSignatures: Array.from(
          new Set([LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE, ...(sf.matchedSignatures ?? [])]),
        ),
        fingerprint:
          sf.fingerprint ??
          computeFingerprint(
            repositoryId,
            file.filename,
            "Secret",
            `${LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE}:${snippet}`,
          ),
      });
    }

    // 2. Log-specific detectors: Authorization headers, Cookies, Connection Strings
    for (const line of sampled) {
      const dedupKey = `${file.filename}:${line.number}`;
      if (seenKeys.has(dedupKey)) continue;

      const text = line.content;
      if (!text.trim()) continue;

      // 2a. Authorization headers (Bearer, Basic, Token, ApiKey, ...)
      AUTH_HEADER_RE.lastIndex = 0;
      const authMatch = AUTH_HEADER_RE.exec(text);
      if (authMatch) {
        const scheme = authMatch[1]!;
        const tokenValue = authMatch[2]!;
        if (!isIgnorableLogValue(tokenValue, customPlaceholders)) {
          const maskedLine = text.replace(tokenValue, maskSecretValue(tokenValue));
          pushLogFinding({
            lineNumber: line.number,
            severity: /^bearer$/i.test(scheme) ? "CRITICAL" : "HIGH",
            kindLabel: `HTTP \`Authorization: ${scheme}\` credential`,
            safeSnippet: maskedLine.trim(),
          });
          continue;
        }
      }

      // 2b. Cookie / Set-Cookie headers
      COOKIE_HEADER_RE.lastIndex = 0;
      const cookieMatch = COOKIE_HEADER_RE.exec(text);
      if (cookieMatch) {
        const rawCookie = cookieMatch[1]!;
        if (hasRealCookieSecret(rawCookie, customPlaceholders)) {
          const maskedLine = text.replace(rawCookie, maskCookieHeader(rawCookie));
          pushLogFinding({
            lineNumber: line.number,
            severity: "HIGH",
            kindLabel: "HTTP Cookie / session credential",
            safeSnippet: maskedLine.trim(),
          });
          continue;
        }
      }

      // 2c. URI connection strings with embedded password
      URI_CREDENTIALS_RE.lastIndex = 0;
      const uriMatch = URI_CREDENTIALS_RE.exec(text);
      if (uriMatch) {
        const fullUri = uriMatch[1]!;
        const rawPassword = uriMatch[2]!;
        if (!isIgnorableLogValue(rawPassword, customPlaceholders)) {
          const maskedUri = fullUri.replace(`:${rawPassword}@`, `:[REDACTED]@`);
          const maskedLine = text.replace(fullUri, maskedUri);
          pushLogFinding({
            lineNumber: line.number,
            severity: "CRITICAL",
            kindLabel: "Database or broker connection string with credentials",
            safeSnippet: maskedLine.trim(),
          });
          continue;
        }
      }

      // 2d. Key=Value connection string password (e.g. Server=...;Password=...;)
      CONN_STRING_PASSWORD_RE.lastIndex = 0;
      const connPwdMatch = CONN_STRING_PASSWORD_RE.exec(text);
      if (connPwdMatch && /\b(?:Server|Data Source|Host|Database|Initial Catalog)=/i.test(text)) {
        const rawPwd = connPwdMatch[1]!;
        if (!isIgnorableLogValue(rawPwd, customPlaceholders)) {
          const maskedLine = text.replace(rawPwd, "[REDACTED]");
          pushLogFinding({
            lineNumber: line.number,
            severity: "CRITICAL",
            kindLabel: "Connection string password",
            safeSnippet: maskedLine.trim(),
          });
        }
      }
    }
  }

  return { findings, skippedLogs };
}

/**
 * Convenience runner returning only `ScanFinding[]` for the unified synchronous
 * rule registry interface.
 */
export function runLogFileSecurityRules(
  fileChanges: readonly FileChange[],
  options: LogFileRuleOptions = {},
): ScanFinding[] {
  return inspectLogFiles(fileChanges, options).findings;
}
