/**
 * Deterministic Secret Pre-Scanner (#1592)
 *
 * Fast, pure, deterministic pre-scan stage running before LLM analysis.
 * Operates purely on diffs / added lines, ignores removed/context lines,
 * respects existing ignore filters and placeholder heuristics, redacts
 * all emitted secrets to maximum 4 leading characters, and merges/deduplicates
 * with LLM results.
 */

import {
  SECRET_FAMILIES,
  isPlaceholder,
  shannonEntropy,
  ASSIGNMENT_MIN_ENTROPY,
  type SecretFamily,
} from "./secret-detector";
import { detectWalletSecretsInLine } from "./wallet-secrets";
import { parseUnifiedPatch, addedLines } from "./diff";
import { decodeTextBuffer, splitDecodedTextIntoLines, stripUtf8Bom } from "./text-encoding";
import { computeDynamicFingerprint } from "./fingerprint";
import { ignoreReasonFor, compileIgnorePatterns } from "./ignore-rules";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import type { Severity } from "@/lib/severity";
import type { FileChange, ScanFinding } from "./scanner";

export interface PrecheckOptions {
  customPlaceholders?: string[];
  customIgnores?: string[];
  repositoryId?: string;
}

/**
 * Redacts a detected raw secret string:
 * Retains at most the first 4 characters followed by a mask.
 * Full secret value is never persisted or emitted.
 */
export function redactSecret(secret: string): string {
  if (!secret) return "";
  if (secret.startsWith("-----BEGIN")) {
    return "-----BEGIN PRIVATE KEY [REDACTED]-----";
  }
  const prefixLen = Math.min(4, secret.length);
  return `${secret.slice(0, prefixLen)}...[REDACTED]`;
}

/**
 * Redacts secret occurrences within a source line snippet.
 */
export function redactSnippetLine(line: string, rawSecrets: string[]): string {
  let redacted = line;
  for (const raw of rawSecrets) {
    if (raw && redacted.includes(raw)) {
      redacted = redacted.split(raw).join(redactSecret(raw));
    }
  }
  return redacted;
}

/**
 * Extracts added lines from a patch string.
 * Strictly ignores removed lines (-) and context lines.
 */
export function extractAddedLinesOnly(patch: string): Array<{ number: number; content: string }> {
  if (!patch) return [];
  const normalized = stripUtf8Bom(patch);

  if (normalized.includes("@@")) {
    const parsed = parseUnifiedPatch(normalized);
    return addedLines(parsed);
  }

  // Fallback line parser for diffs without hunk headers
  const lines = normalized.split(/\r?\n/);
  const result: Array<{ number: number; content: string }> = [];
  let lineNum = 1;

  for (const line of lines) {
    if (line.startsWith("+++") || line.startsWith("---")) {
      continue;
    }
    if (line.startsWith("+")) {
      const rawContent = line.slice(1);
      result.push({
        number: lineNum,
        content: lineNum === 1 ? stripUtf8Bom(rawContent) : rawContent,
      });
      lineNum++;
    } else if (!line.startsWith("-")) {
      lineNum++;
    }
  }

  return result;
}

/**
 * Decodes a raw file buffer (UTF-16LE/BE, UTF-8 with BOM, UTF-8) before running
 * deterministic secret precheck rules, skipping true binary payloads.
 */
export function precheckFileBuffer(
  filename: string,
  rawBytes: Uint8Array | Buffer,
  options: PrecheckOptions = {},
): ScanFinding[] {
  const decoded = decodeTextBuffer(rawBytes);
  if (decoded.isBinary || decoded.text === null) {
    return [];
  }
  const lines = splitDecodedTextIntoLines(decoded.text);
  if (lines.length === 0) return [];
  const syntheticPatch = `@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => `+${l.content}`).join("\n")}`;
  return precheckFilePatch(filename, syntheticPatch, options);
}

/**
 * Pure function: Scans a single file's patch for deterministic secrets.
 */
export function precheckFilePatch(
  filename: string,
  patch: string,
  options: PrecheckOptions = {},
): ScanFinding[] {
  const { customPlaceholders = [], customIgnores = [], repositoryId = "default-repo" } = options;

  // Respect custom ignores from .secureflowignore, but continue running
  // deterministic pre-scan on files skipped from LLM scanning by default patterns (#1983).
  const compiledIgnores = compileIgnorePatterns(customIgnores);
  const forCustom = filename.replace(/\\/g, "/");
  if (compiledIgnores.some((pattern) => pattern.test(forCustom))) {
    return [];
  }

  const added = extractAddedLinesOnly(patch);
  const findings: ScanFinding[] = [];

  for (const line of added) {
    const content = line.content;
    const detectedInLine: string[] = [];
    let activeFinding: ScanFinding | null = null;

    const walletMatches = detectWalletSecretsInLine(content, {
      filename,
      customPlaceholders,
    });
    for (const walletMatch of walletMatches) {
      if (isPlaceholder(walletMatch.rawValue, customPlaceholders)) {
        continue;
      }
      detectedInLine.push(walletMatch.rawValue);
      if (!activeFinding) {
        const redacted = redactSecret(walletMatch.rawValue);
        const dynFp = computeDynamicFingerprint(repositoryId, filename, "Secret", redacted);
        const detected = detectFileLanguage(filename, patch);

        activeFinding = {
          type: "Secret",
          severity: walletMatch.severity,
          confidence: "HIGH",
          confidenceReason: `Deterministic pre-scan: ${walletMatch.familyName} pattern match.`,
          description: `Deterministic pre-scan: ${walletMatch.familyName} detected on line ${line.number}.`,
          fileLocation: filename,
          codeSnippet: content,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: dynFp.fingerprint,
          signatureVersion: dynFp.signatureVersion,
          matchedSignatures: [walletMatch.familyId, "precheck-deterministic"],
          isZeroDay: false,
          language: detected.language,
          ...(detected.framework ? { framework: detected.framework } : {}),
        };
      }
    }

    for (const family of SECRET_FAMILIES) {
      family.pattern.lastIndex = 0;
      let match: RegExpExecArray | null;

      while ((match = family.pattern.exec(content)) !== null) {
        const rawSecret = family.extractValue ? family.extractValue(match) : match[0];

        if (detectedInLine.includes(rawSecret)) {
          continue;
        }

        // Filter out obvious placeholders and documentation samples
        if (isPlaceholder(rawSecret, customPlaceholders)) {
          continue;
        }

        // Validate Shannon entropy for quoted generic assignments
        if (
          family.id === "quoted-secret-assignment" &&
          shannonEntropy(rawSecret) < ASSIGNMENT_MIN_ENTROPY
        ) {
          continue;
        }

        detectedInLine.push(rawSecret);

        if (!activeFinding) {
          const redacted = redactSecret(rawSecret);
          const dynFp = computeDynamicFingerprint(repositoryId, filename, "Secret", redacted);
          const detected = detectFileLanguage(filename, patch);

          activeFinding = {
            type: "Secret",
            severity: family.severity,
            confidence: "HIGH",
            confidenceReason: `Deterministic pre-scan: ${family.name} pattern match.`,
            description: `Deterministic pre-scan: ${family.name} detected on line ${line.number}.`,
            fileLocation: filename,
            codeSnippet: content,
            lineStart: line.number,
            lineEnd: line.number,
            dynamicFingerprint: dynFp.fingerprint,
            signatureVersion: dynFp.signatureVersion,
            matchedSignatures: [family.id, "precheck-deterministic"],
            isZeroDay: false,
            language: detected.language,
            ...(detected.framework ? { framework: detected.framework } : {}),
          };
        }
      }
    }

    if (activeFinding && detectedInLine.length > 0) {
      activeFinding.codeSnippet = redactSnippetLine(content, detectedInLine);
      findings.push(activeFinding);
    }
  }

  return findings;
}

/**
 * Pure function taking diff changes and returning deterministic findings.
 * Reuses existing `ScanFinding` types without parallel formats.
 */
export function runDeterministicPrecheck(
  files: FileChange[],
  options: PrecheckOptions = {},
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  for (const file of files) {
    if (!file.patch || !file.patch.trim()) continue;
    const fileFindings = precheckFilePatch(file.filename, file.patch, options);
    findings.push(...fileFindings);
  }
  return findings;
}

/**
 * Deduplicates and merges precheck and deterministic findings with LLM scan findings.
 * If both report on the same file and line, or share a dynamic/standard fingerprint,
 * deterministic findings take priority and duplicate LLM findings are avoided.
 */
export function mergePrecheckWithLlmFindings(
  precheckFindings: ScanFinding[],
  llmFindings: ScanFinding[],
): ScanFinding[] {
  const seenLocations = new Set<string>();
  const seenFingerprints = new Set<string>();
  const merged: ScanFinding[] = [];

  for (const f of precheckFindings) {
    const key = `${f.fileLocation}:${f.lineStart ?? 0}`;
    seenLocations.add(key);
    if (f.dynamicFingerprint) {
      seenFingerprints.add(f.dynamicFingerprint);
    }
    const standardFp = (f as { fingerprint?: string }).fingerprint;
    if (standardFp) {
      seenFingerprints.add(standardFp);
    }
    merged.push(f);
  }

  for (const f of llmFindings) {
    const key = `${f.fileLocation}:${f.lineStart ?? 0}`;
    const dynFp = f.dynamicFingerprint;
    const standardFp = (f as { fingerprint?: string }).fingerprint;

    const isDuplicate =
      seenLocations.has(key) ||
      (dynFp !== undefined && seenFingerprints.has(dynFp)) ||
      (standardFp !== undefined && seenFingerprints.has(standardFp));

    if (!isDuplicate) {
      seenLocations.add(key);
      if (dynFp) seenFingerprints.add(dynFp);
      if (standardFp) seenFingerprints.add(standardFp);
      merged.push(f);
    }
  }

  return merged;
}

import { analyzeDiffTaintFlows } from "./taint-precheck";
export { analyzeDiffTaintFlows } from "./taint-precheck";

export function runComprehensivePrecheck(
  files: FileChange[],
  options: PrecheckOptions = {},
): ScanFinding[] {
  const secretFindings = runDeterministicPrecheck(files, options);
  const taintFindings = analyzeDiffTaintFlows(files, options.repositoryId);
  return mergePrecheckWithLlmFindings(secretFindings, taintFindings);
}
