import crypto from "node:crypto";
import {
  applyUnifiedPatchWithConflictDetection,
  type FuzzyPatchApplyResult,
} from "./patch-applier";
import {
  verifyUnifiedPatchSafety,
  type PatchSafetyResult,
  type VerifyPatchSafetyOptions,
} from "./patch-safety";

export type LineEndingStyle = "crlf" | "lf" | "mixed";

export interface FileLineEndingProfile {
  style: LineEndingStyle;
  crlfCount: number;
  lfCount: number;
  dominantEol: "\r\n" | "\n";
  hasTrailingNewline: boolean;
}

export interface AtomicPatchBatchEntry extends VerifyPatchSafetyOptions {
  filePath: string;
  originalContent: string;
  patch: string;
}

export interface AtomicPatchFileRollbackEntry {
  filePath: string;
  beforeSha256: string;
  afterSha256: string;
  rolledBack: boolean;
  eolStyle: LineEndingStyle;
}

export interface AtomicPatchBatchFileOutcome {
  filePath: string;
  success: boolean;
  safety: PatchSafetyResult;
  applyResult?: FuzzyPatchApplyResult;
  patchedContent: string;
  beforeSha256: string;
  afterSha256: string;
  failureReason?: string;
}

export interface AtomicMultiFilePatchBatchResult {
  applied: boolean;
  failedFilePaths: string[];
  files: AtomicPatchBatchFileOutcome[];
  rollbackManifest: AtomicPatchFileRollbackEntry[];
}

function sha256Hex(content: string): string {
  return crypto.createHash("sha256").update(content, "utf8").digest("hex");
}

/**
 * Inspects line ending posture across an entire file before patching so CRLF,
 * LF, and no-trailing-EOF conventions can be preserved deterministically.
 */
export function detectFileLineEndingStyle(content: string): FileLineEndingProfile {
  const crlfMatches = content.match(/\r\n/g);
  const crlfCount = crlfMatches ? crlfMatches.length : 0;
  const withoutCrlf = content.replace(/\r\n/g, "");
  const lfMatches = withoutCrlf.match(/\n/g);
  const lfCount = lfMatches ? lfMatches.length : 0;

  let style: LineEndingStyle = "lf";
  if (crlfCount > 0 && lfCount === 0) {
    style = "crlf";
  } else if (crlfCount > 0 && lfCount > 0) {
    style = "mixed";
  }

  const dominantEol: "\r\n" | "\n" = crlfCount > lfCount ? "\r\n" : "\n";
  const hasTrailingNewline = content.endsWith("\r\n") || content.endsWith("\n");

  return {
    style,
    crlfCount,
    lfCount,
    dominantEol,
    hasTrailingNewline,
  };
}

/**
 * Reconstructs file content from LF-normalized lines while honoring the
 * original file's dominant EOL separator and EOF trailing-newline posture.
 */
export function applyEolPreservingReplacement(
  originalContent: string,
  patchedLines: readonly string[],
  options: { forceTrailingNewline?: boolean; stripTrailingNewline?: boolean } = {},
): string {
  const profile = detectFileLineEndingStyle(originalContent);
  const joined = patchedLines.join(profile.dominantEol);
  const shouldIncludeTrailingNewline = options.stripTrailingNewline
    ? false
    : options.forceTrailingNewline
      ? patchedLines.length > 0
      : profile.hasTrailingNewline && patchedLines.length > 0;

  return shouldIncludeTrailingNewline ? `${joined}${profile.dominantEol}` : joined;
}

/**
 * Compares a source line against a diff context/remove line, optionally
 * tolerating trailing-space or leading-indentation shifts only when exact
 * non-whitespace semantic tokens match verbatim.
 */
export function matchContextLineNormalized(
  sourceLine: string,
  patchContextLine: string,
  allowWhitespaceTolerance = true,
): boolean {
  const normSource = sourceLine.replace(/\r$/, "");
  const normPatch = patchContextLine.replace(/\r$/, "");
  if (normSource === normPatch) {
    return true;
  }
  if (!allowWhitespaceTolerance) {
    return false;
  }
  if (normSource.trimEnd() === normPatch.trimEnd()) {
    return true;
  }
  return normSource.trim().length > 0 && normSource.trim() === normPatch.trim();
}

/**
 * Validates and applies a multi-file patch batch atomically with cryptographic
 * pre-image SHA-256 rollback manifests. Any single file violation or context
 * conflict rolls back the entire batch cleanly with zero partial mutations.
 */
export function executeAtomicMultiFilePatchBatch(
  entries: readonly AtomicPatchBatchEntry[],
  options: {
    allowWhitespaceTolerance?: boolean;
    preserveEol?: boolean;
    maxFuzzyOffset?: number;
  } = {},
): AtomicMultiFilePatchBatchResult {
  const allowWhitespaceTolerance = options.allowWhitespaceTolerance ?? true;
  const preserveEol = options.preserveEol ?? true;
  const outcomes: AtomicPatchBatchFileOutcome[] = [];
  const failedFilePaths: string[] = [];

  for (const entry of entries) {
    const beforeSha256 = sha256Hex(entry.originalContent);
    const safety = verifyUnifiedPatchSafety(entry.patch, {
      expectedPath: entry.expectedPath ?? entry.filePath,
      targetLine: entry.targetLine,
      windowRadius: entry.windowRadius,
      maxDeletedLines: entry.maxDeletedLines,
    });

    if (!safety.safe) {
      failedFilePaths.push(entry.filePath);
      outcomes.push({
        filePath: entry.filePath,
        success: false,
        safety,
        patchedContent: entry.originalContent,
        beforeSha256,
        afterSha256: beforeSha256,
        failureReason: safety.violations.map((v) => `${v.code}: ${v.message}`).join("; "),
      });
      continue;
    }

    const applyResult = applyUnifiedPatchWithConflictDetection(entry.originalContent, entry.patch, {
      expectedFilePath: entry.filePath,
      maxFuzzyOffset: options.maxFuzzyOffset,
      allowWhitespaceTolerance,
      preserveEol,
    });

    if (!applyResult.success || applyResult.patchedContent === undefined) {
      failedFilePaths.push(entry.filePath);
      outcomes.push({
        filePath: entry.filePath,
        success: false,
        safety,
        applyResult,
        patchedContent: entry.originalContent,
        beforeSha256,
        afterSha256: beforeSha256,
        failureReason: applyResult.conflicts.map((c) => c.message).join("; ") || "Patch failed",
      });
      continue;
    }

    const afterSha256 = sha256Hex(applyResult.patchedContent);
    outcomes.push({
      filePath: entry.filePath,
      success: true,
      safety,
      applyResult,
      patchedContent: applyResult.patchedContent,
      beforeSha256,
      afterSha256,
    });
  }

  if (failedFilePaths.length > 0) {
    const rolledBackFiles: AtomicPatchBatchFileOutcome[] = outcomes.map((item, idx) => ({
      ...item,
      patchedContent: entries[idx]!.originalContent,
      afterSha256: item.beforeSha256,
    }));

    const rollbackManifest: AtomicPatchFileRollbackEntry[] = rolledBackFiles.map((item, idx) => ({
      filePath: item.filePath,
      beforeSha256: item.beforeSha256,
      afterSha256: item.beforeSha256,
      rolledBack: true,
      eolStyle: detectFileLineEndingStyle(entries[idx]!.originalContent).style,
    }));

    return {
      applied: false,
      failedFilePaths,
      files: rolledBackFiles,
      rollbackManifest,
    };
  }

  const rollbackManifest: AtomicPatchFileRollbackEntry[] = outcomes.map((item, idx) => ({
    filePath: item.filePath,
    beforeSha256: item.beforeSha256,
    afterSha256: item.afterSha256,
    rolledBack: false,
    eolStyle: detectFileLineEndingStyle(entries[idx]!.originalContent).style,
  }));

  return {
    applied: true,
    failedFilePaths: [],
    files: outcomes,
    rollbackManifest,
  };
}
