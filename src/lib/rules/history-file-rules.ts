/**
 * Deterministic Committed Shell & Editor History File Scanner (#3076)
 *
 * Flags committed `.bash_history`, `.zsh_history`, `.python_history`, and
 * `.viminfo` files at HIGH severity even when no secret matches are present,
 * scans their contents using existing secret detectors plus CLI-specific
 * credential patterns to report matches with exact line numbers, and
 * recommends removing them from version control and adding `.gitignore` entries.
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
import { isRemovedFileChange, type RuleFileChange } from "./rule-contracts";

export const HISTORY_FILE_RULE_IDS = {
  HISTORY_FILE_COMMITTED: "SEC_HISTORY_FILE_COMMITTED",
  HISTORY_FILE_SECRET: "SEC_HISTORY_FILE_SECRET",
} as const;

export type HistoryFileRuleId = (typeof HISTORY_FILE_RULE_IDS)[keyof typeof HISTORY_FILE_RULE_IDS];

export const COMMITTED_HISTORY_FILENAMES = [
  ".bash_history",
  ".zsh_history",
  ".python_history",
  ".viminfo",
] as const;

const HISTORY_FILENAME_SET = new Set<string>(COMMITTED_HISTORY_FILENAMES);

export interface HistoryFileRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface NumberedLine {
  number: number;
  content: string;
}

const ALREADY_MASKED_OR_PLACEHOLDER_RE =
  /^(?:\[?(?:REDACTED|MASKED|HIDDEN|FILTERED|OMITTED|SECRET)\]?|\*{3,}|x{4,}|<[^>\r\n]+>|\$\{[^}\r\n]+\})$/i;

const ZSH_EXTENDED_PREFIX_RE = /^:\s*\d+:\d+;/;

const AUTH_HEADER_RE =
  /\bAuthorization["']?\s*[:=]\s*["']?(Bearer|Basic|Token|ApiKey|Api-Key|OAuth)\s+([^\s"',;\r\n]{6,})/gi;

const URI_CREDENTIALS_RE =
  /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?):\/\/[^:\s/"']+:([^@\s/"']+)@[^\s"'`<>]+)/gi;

const CLI_PASSWORD_FLAG_RE =
  /(?:^|\s)(?:--password|--passwd|--token|--api-key|-p)(?:=|[ \t]+)(["']?)([^\s"'\r\n]{6,512})\1/gi;

const CURL_BASIC_AUTH_RE =
  /(?:^|\s)(?:-u|--user)[ \t]+(["']?)([^:\s"'\r\n]{1,128}:([^\s"'\r\n]{4,512}))\1/gi;

const ENV_OR_ASSIGN_SECRET_RE =
  /\b(?:export[ \t]+)?([A-Za-z0-9_]{0,48}(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH)[A-Za-z0-9_]{0,48})[ \t]*=[ \t]*(["']?)([^\s"'\r\n]{8,512})\2/gi;

/**
 * Returns `true` if `filename` points to a shell or editor history file
 * (`.bash_history`, `.zsh_history`, `.python_history`, or `.viminfo`).
 */
export function isShellHistoryFile(filename: string): boolean {
  if (!filename || typeof filename !== "string") return false;
  const normalized = filename.trim().replace(/\\/g, "/");
  const base = path.posix.basename(normalized).toLowerCase();
  return HISTORY_FILENAME_SET.has(base);
}

function buildHistoryGitignoreGuidance(filename: string): string {
  const base = path.posix.basename(filename.trim().replace(/\\/g, "/")) || ".bash_history";
  const recommendedEntries = Array.from(new Set([base, ...COMMITTED_HISTORY_FILENAMES]));

  return [
    `1. Remove the history file from Git tracking without deleting your local shell history:`,
    `   \`\`\`bash`,
    `   git rm --cached ${filename}`,
    `   \`\`\``,
    `2. Add history files to \`.gitignore\` so command histories are never committed:`,
    `   \`\`\`gitignore`,
    ...recommendedEntries.map((entry) => `   ${entry}`),
    `   \`\`\``,
    `3. Rotate any passwords, tokens, or API keys that were executed in those commands.`,
  ].join("\n");
}

function extractHistoryLines(file: FileChange): NumberedLine[] {
  if (typeof file.content === "string" && file.content.length > 0) {
    return file.content
      .replace(/\r\n/g, "\n")
      .split("\n")
      .map((content, idx) => ({ number: idx + 1, content }));
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) return [];

  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      const added = parsed.lines.filter((l) => l.kind === "added");
      if (added.length > 0) {
        return added.map((line) => ({
          number: line.number,
          content: line.content,
        }));
      }
    } catch {
      // Fall through to raw split
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((content, idx) => ({ number: idx + 1, content }));
}

function normalizeHistoryLineForDetection(rawLine: string, filename: string): string {
  const base = path.posix.basename(filename.trim().replace(/\\/g, "/")).toLowerCase();
  if (base === ".zsh_history" && ZSH_EXTENDED_PREFIX_RE.test(rawLine)) {
    return rawLine.replace(ZSH_EXTENDED_PREFIX_RE, "");
  }
  return rawLine;
}

function isIgnorableValue(value: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length < 4) return true;
  if (ALREADY_MASKED_OR_PLACEHOLDER_RE.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

/**
 * Inspects committed `.bash_history`, `.zsh_history`, `.python_history`, and
 * `.viminfo` files. Produces a HIGH severity finding for any committed history
 * file even without secret matches, and scans lines with existing secret
 * detectors to report matches by exact line number (#3076).
 */
export function inspectHistoryFiles(
  fileChanges: readonly RuleFileChange[],
  options: HistoryFileRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "historyFiles",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const committedRuleDisabled = filter.isRuleDisabled(HISTORY_FILE_RULE_IDS.HISTORY_FILE_COMMITTED);
  const secretRuleDisabled = filter.isRuleDisabled(HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET);
  if (committedRuleDisabled && secretRuleDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];

  for (const file of fileChanges) {
    if (isRemovedFileChange(file)) continue;
    if (!isShellHistoryFile(file.filename)) continue;

    const baseName = path.posix.basename(file.filename.replace(/\\/g, "/"));
    const rawLines = extractHistoryLines(file);
    const gitignoreGuide = buildHistoryGitignoreGuidance(file.filename);
    const firstLineNumber = rawLines.find((l) => l.content.trim().length > 0)?.number ?? 1;

    // 1. Always flag committed history file as HIGH severity even without a secret match
    if (!committedRuleDisabled) {
      const firstNonEmpty =
        rawLines.find((l) => l.content.trim().length > 0)?.content.trim() || baseName;
      const boundedPreview =
        firstNonEmpty.length > 512 ? `${firstNonEmpty.slice(0, 512)}...` : firstNonEmpty;
      const committedSnippet = maskFindingText(boundedPreview);
      const committedFp = computeFingerprint(
        repositoryId,
        file.filename,
        "Misconfiguration",
        `${HISTORY_FILE_RULE_IDS.HISTORY_FILE_COMMITTED}:${baseName}`,
      );
      const committedDynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Misconfiguration",
        `${HISTORY_FILE_RULE_IDS.HISTORY_FILE_COMMITTED}:${baseName}`,
      );

      findings.push({
        type: "Misconfiguration",
        severity: "HIGH",
        confidence: "HIGH",
        confidenceReason: `Deterministic history file exposure rule: ${HISTORY_FILE_RULE_IDS.HISTORY_FILE_COMMITTED}`,
        fileLocation: file.filename,
        lineStart: firstLineNumber,
        lineEnd: firstLineNumber,
        codeSnippet: committedSnippet,
        description: `[${HISTORY_FILE_RULE_IDS.HISTORY_FILE_COMMITTED}] (CWE-532) Committed shell/editor history file \`${file.filename}\` detected. History files routinely capture typed passwords, tokens, and internal hostnames. Remove this file from Git and add \`${baseName}\` to \`.gitignore\`.`,
        remediation: gitignoreGuide,
        guidance: gitignoreGuide,
        cwe: "CWE-532",
        matchedSignatures: [HISTORY_FILE_RULE_IDS.HISTORY_FILE_COMMITTED],
        fingerprint: committedFp,
        dynamicFingerprint: committedDynFp.fingerprint,
      });
    }

    if (secretRuleDisabled || rawLines.length === 0) continue;

    // Normalize lines for detection while retaining exact original line numbers
    // and bounding individual lines to avoid O(n^2) secret-regex scans on adversarial blobs.
    const MAX_HISTORY_LINE_CHARS = 8192;
    const normalizedLines: NumberedLine[] = rawLines.slice(0, 2000).map((l) => {
      const normalized = normalizeHistoryLineForDetection(l.content, file.filename);
      return {
        number: l.number,
        content:
          normalized.length > MAX_HISTORY_LINE_CHARS
            ? normalized.slice(0, MAX_HISTORY_LINE_CHARS)
            : normalized,
      };
    });

    const seenSecretLines = new Set<number>();

    // 2a. Run shared secret pre-detector across numbered history lines
    const sharedFindings = detectSecretsInAddedLines(
      file.filename,
      normalizedLines,
      [...customPlaceholders],
      repositoryId,
    );

    for (const sf of sharedFindings) {
      const lineNum = sf.lineStart ?? 1;
      seenSecretLines.add(lineNum);
      const safeSnippet = maskFindingText(sf.codeSnippet || "");
      const standardFp =
        sf.fingerprint ??
        computeFingerprint(
          repositoryId,
          file.filename,
          "Secret",
          `${HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET}:${lineNum}:${safeSnippet}`,
        );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET}:${lineNum}:${safeSnippet}`,
      );

      findings.push({
        ...sf,
        type: "Secret",
        severity: sf.severity ?? "HIGH",
        confidence: "HIGH",
        confidenceReason: `Deterministic history file secret rule: ${HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET}`,
        fileLocation: file.filename,
        lineStart: lineNum,
        lineEnd: sf.lineEnd ?? lineNum,
        codeSnippet: safeSnippet,
        description: `[${HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET}] (CWE-798) ${sf.description} Found in history file \`${file.filename}\` at line ${lineNum}. Add \`${baseName}\` to \`.gitignore\` and rotate the credential.`,
        remediation: gitignoreGuide,
        guidance: gitignoreGuide,
        cwe: sf.cwe ?? "CWE-798",
        matchedSignatures: Array.from(
          new Set([HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET, ...(sf.matchedSignatures ?? [])]),
        ),
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      });
    }

    // 2b. CLI & history-specific credential patterns on remaining lines
    const pushLineSecret = (params: {
      lineNumber: number;
      severity: Severity;
      kindLabel: string;
      safeSnippet: string;
    }) => {
      if (seenSecretLines.has(params.lineNumber)) return;
      seenSecretLines.add(params.lineNumber);

      const maskedSnippet = maskFindingText(params.safeSnippet);
      const standardFp = computeFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET}:${params.lineNumber}:${maskedSnippet}`,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET}:${params.lineNumber}:${maskedSnippet}`,
      );

      findings.push({
        type: "Secret",
        severity: params.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic history file secret rule: ${HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET}`,
        fileLocation: file.filename,
        lineStart: params.lineNumber,
        lineEnd: params.lineNumber,
        codeSnippet: maskedSnippet,
        description: `[${HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET}] (CWE-798) ${params.kindLabel} detected in history file \`${file.filename}\` at line ${params.lineNumber}. Add \`${baseName}\` to \`.gitignore\` and rotate the credential.`,
        remediation: gitignoreGuide,
        guidance: gitignoreGuide,
        cwe: "CWE-798",
        matchedSignatures: [HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET],
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      });
    };

    for (const line of normalizedLines) {
      if (seenSecretLines.has(line.number)) continue;
      const text = line.content.trim();
      if (!text || text.length > 16_384) continue;

      AUTH_HEADER_RE.lastIndex = 0;
      const authMatch = AUTH_HEADER_RE.exec(text);
      if (authMatch) {
        const tokenValue = authMatch[2]!;
        if (!isIgnorableValue(tokenValue, customPlaceholders)) {
          pushLineSecret({
            lineNumber: line.number,
            severity: "HIGH",
            kindLabel: `HTTP Authorization (${authMatch[1]}) credential`,
            safeSnippet: text.replace(tokenValue, maskSecretValue(tokenValue)),
          });
          continue;
        }
      }

      URI_CREDENTIALS_RE.lastIndex = 0;
      const uriMatch = URI_CREDENTIALS_RE.exec(text);
      if (uriMatch) {
        const rawPwd = uriMatch[2]!;
        if (!isIgnorableValue(rawPwd, customPlaceholders)) {
          pushLineSecret({
            lineNumber: line.number,
            severity: "CRITICAL",
            kindLabel: "URL/connection string with embedded password",
            safeSnippet: text.replace(`:${rawPwd}@`, ":[REDACTED]@"),
          });
          continue;
        }
      }

      CURL_BASIC_AUTH_RE.lastIndex = 0;
      const curlAuthMatch = CURL_BASIC_AUTH_RE.exec(text);
      if (curlAuthMatch) {
        const rawPair = curlAuthMatch[2]!;
        const rawSecret = curlAuthMatch[3]!;
        if (!isIgnorableValue(rawSecret, customPlaceholders)) {
          pushLineSecret({
            lineNumber: line.number,
            severity: "HIGH",
            kindLabel: "CLI basic authentication credential",
            safeSnippet: text.replace(rawPair, rawPair.replace(`:${rawSecret}`, ":[REDACTED]")),
          });
          continue;
        }
      }

      CLI_PASSWORD_FLAG_RE.lastIndex = 0;
      const flagMatch = CLI_PASSWORD_FLAG_RE.exec(text);
      if (flagMatch) {
        const flagSecret = flagMatch[2]!;
        if (!isIgnorableValue(flagSecret, customPlaceholders)) {
          pushLineSecret({
            lineNumber: line.number,
            severity: "HIGH",
            kindLabel: "CLI password or token argument",
            safeSnippet: text.replace(flagSecret, maskSecretValue(flagSecret)),
          });
          continue;
        }
      }

      ENV_OR_ASSIGN_SECRET_RE.lastIndex = 0;
      const assignMatch = ENV_OR_ASSIGN_SECRET_RE.exec(text);
      if (assignMatch) {
        const rawSecret = assignMatch[3]!;
        if (!isIgnorableValue(rawSecret, customPlaceholders)) {
          pushLineSecret({
            lineNumber: line.number,
            severity: "HIGH",
            kindLabel: `Inline ${assignMatch[1]} credential assignment`,
            safeSnippet: text.replace(rawSecret, maskSecretValue(rawSecret)),
          });
        }
      }
    }
  }

  return findings;
}

/**
 * Synchronous rule runner compatible with `RULE_RUNNER_REGISTRY`.
 */
export function runHistoryFileSecurityRules(
  fileChanges: readonly RuleFileChange[],
  options: HistoryFileRuleOptions = {},
): ScanFinding[] {
  return inspectHistoryFiles(fileChanges, options);
}
