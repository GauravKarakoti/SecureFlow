import { createHash } from "node:crypto";
import {
  applyUnifiedPatchWithConflictDetection,
  parseUnifiedDiff,
  type ParsedDiffHunk,
  type PatchConflict,
} from "./patch-applier";
import {
  validatePatchTargetPath,
  type TransactionalBatchResult,
} from "./transactional-patch-guard";

export interface HunkOverlapDiagnostic {
  firstHunkIndex: number;
  secondHunkIndex: number;
  rangeA: [number, number];
  rangeB: [number, number];
  message: string;
}

export interface MultiFilePatchEntry {
  filePath: string;
  patch: string;
}

export interface RollbackFileVerification {
  filePath: string;
  originalSha256: string;
  patchedSha256: string;
  rolledBackSha256: string;
  rollbackVerified: boolean;
  conflicts: PatchConflict[];
  overlaps: HunkOverlapDiagnostic[];
}

export interface MultiFilePatchVerificationResult {
  allValid: boolean;
  rollbackVerified: boolean;
  files: RollbackFileVerification[];
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function normalizeLineEndings(text: string): string {
  return text.replace(/\r\n/g, "\n");
}

function getHunkOldRange(hunk: ParsedDiffHunk): [number, number] {
  const start = hunk.oldStart;
  const span = Math.max(1, hunk.oldCount);
  return [start, start + span - 1];
}

/**
 * Detects overlapping or duplicate line ranges across a list of parsed diff hunks.
 */
export function detectOverlappingHunks(
  hunks: readonly ParsedDiffHunk[],
): HunkOverlapDiagnostic[] {
  const diagnostics: HunkOverlapDiagnostic[] = [];
  for (let i = 0; i < hunks.length; i++) {
    const [startA, endA] = getHunkOldRange(hunks[i]!);
    for (let j = i + 1; j < hunks.length; j++) {
      const [startB, endB] = getHunkOldRange(hunks[j]!);
      if (startA <= endB && startB <= endA) {
        diagnostics.push({
          firstHunkIndex: i,
          secondHunkIndex: j,
          rangeA: [startA, endA],
          rangeB: [startB, endB],
          message: `Hunk #${j + 1} (${startB}-${endB}) overlaps hunk #${i + 1} (${startA}-${endA})`,
        });
      }
    }
  }
  return diagnostics;
}

/**
 * Builds the inverse unified diff of a parsed patch so applying it to the
 * patched text restores the original content byte-for-byte.
 */
export function buildInverseUnifiedDiff(patch: string): string {
  const parsed = parseUnifiedDiff(patch);
  if (parsed.parseError || parsed.hunks.length === 0) {
    return "";
  }

  const oldPath = parsed.newPath || parsed.oldPath || "file";
  const newPath = parsed.oldPath || parsed.newPath || "file";
  const out: string[] = [`--- a/${oldPath}`, `+++ b/${newPath}`];

  for (const hunk of parsed.hunks) {
    out.push(`@@ -${hunk.newStart},${hunk.newCount} +${hunk.oldStart},${hunk.oldCount} @@`);
    for (const line of hunk.lines) {
      if (line.type === "add") {
        out.push(`-${line.text}`);
      } else if (line.type === "remove") {
        out.push(`+${line.text}`);
      } else {
        out.push(` ${line.text}`);
      }
    }
  }

  return `${out.join("\n")}\n`;
}

/**
 * Dry-run verifies a multi-file patch set: checks for overlapping hunks
 * per file, applies each patch, and verifies SHA-256 round-trip rollback identity.
 */
export function verifyMultiFilePatchWithRollback(
  filesByPath: Record<string, string>,
  patches: readonly MultiFilePatchEntry[],
  options: { maxFuzzyOffset?: number } = {},
): MultiFilePatchVerificationResult {
  const grouped = new Map<string, MultiFilePatchEntry[]>();
  for (const entry of patches) {
    const list = grouped.get(entry.filePath) ?? [];
    list.push(entry);
    grouped.set(entry.filePath, list);
  }

  const fileResults: RollbackFileVerification[] = [];

  for (const [filePath, entries] of grouped.entries()) {
    const original = filesByPath[filePath];
    if (typeof original !== "string") {
      fileResults.push({
        filePath,
        originalSha256: "",
        patchedSha256: "",
        rolledBackSha256: "",
        rollbackVerified: false,
        conflicts: [
          {
            hunkIndex: 0,
            reason: "header_mismatch",
            expectedLine: 1,
            message: `Target file '${filePath}' not found in workspace snapshot`,
          },
        ],
        overlaps: [],
      });
      continue;
    }

    const allHunks: ParsedDiffHunk[] = [];
    for (const e of entries) {
      const parsed = parseUnifiedDiff(e.patch);
      allHunks.push(...parsed.hunks);
    }

    const overlaps = detectOverlappingHunks(allHunks);
    if (overlaps.length > 0) {
      const origHash = sha256Hex(normalizeLineEndings(original));
      fileResults.push({
        filePath,
        originalSha256: origHash,
        patchedSha256: origHash,
        rolledBackSha256: origHash,
        rollbackVerified: false,
        conflicts: overlaps.map((o) => ({
          hunkIndex: o.secondHunkIndex,
          reason: "overlapping_hunks",
          expectedLine: o.rangeB[0],
          message: o.message,
        })),
        overlaps,
      });
      continue;
    }

    let working = normalizeLineEndings(original);
    const originalSha256 = sha256Hex(working);
    const appliedPatches: string[] = [];
    const conflicts: PatchConflict[] = [];

    for (const e of entries) {
      const res = applyUnifiedPatchWithConflictDetection(working, e.patch, {
        expectedFilePath: filePath,
        maxFuzzyOffset: options.maxFuzzyOffset ?? 5,
      });
      if (!res.success || typeof res.patchedContent !== "string") {
        conflicts.push(...res.conflicts);
        break;
      }
      working = normalizeLineEndings(res.patchedContent);
      appliedPatches.push(e.patch);
    }

    if (conflicts.length > 0) {
      fileResults.push({
        filePath,
        originalSha256,
        patchedSha256: "",
        rolledBackSha256: "",
        rollbackVerified: false,
        conflicts,
        overlaps: [],
      });
      continue;
    }

    const patchedSha256 = sha256Hex(working);
    let rollbackWorking = working;
    let rollbackFailed = false;

    for (let i = appliedPatches.length - 1; i >= 0; i--) {
      const inverse = buildInverseUnifiedDiff(appliedPatches[i]!);
      const rbRes = applyUnifiedPatchWithConflictDetection(rollbackWorking, inverse, {
        maxFuzzyOffset: options.maxFuzzyOffset ?? 5,
      });
      if (!rbRes.success || typeof rbRes.patchedContent !== "string") {
        rollbackFailed = true;
        conflicts.push(...rbRes.conflicts);
        break;
      }
      rollbackWorking = normalizeLineEndings(rbRes.patchedContent);
    }

    const rolledBackSha256 = rollbackFailed ? "" : sha256Hex(rollbackWorking);
    const rollbackVerified = !rollbackFailed && rolledBackSha256 === originalSha256;

    fileResults.push({
      filePath,
      originalSha256,
      patchedSha256,
      rolledBackSha256,
      rollbackVerified,
      conflicts,
      overlaps: [],
    });
  }

  const allValid = fileResults.every((f) => f.conflicts.length === 0 && f.overlaps.length === 0);
  const rollbackVerified = allValid && fileResults.every((f) => f.rollbackVerified);

  return {
    allValid,
    rollbackVerified,
    files: fileResults,
  };
}

export function verifyAndApplyMultiFileTransactionally(
  repoRoot: string,
  filesByPath: Record<string, string>,
  patches: readonly MultiFilePatchEntry[],
  options: { maxFuzzyOffset?: number } = {},
): TransactionalBatchResult<RollbackFileVerification> {
  for (const entry of patches) {
    const pathCheck = validatePatchTargetPath(repoRoot, entry.filePath);
    if (!pathCheck.valid) {
      return {
        committed: false,
        rolledBack: true,
        updatedFiles: { ...filesByPath },
        blockedPathReason: pathCheck.reason,
        failedFilePath: entry.filePath,
        details: [],
      };
    }
  }

  const verification = verifyMultiFilePatchWithRollback(filesByPath, patches, options);
  if (!verification.allValid || !verification.rollbackVerified) {
    const failed = verification.files.find(
      (f) => f.conflicts.length > 0 || f.overlaps.length > 0 || !f.rollbackVerified,
    );
    return {
      committed: false,
      rolledBack: true,
      updatedFiles: { ...filesByPath },
      failedFilePath: failed?.filePath,
      details: verification.files,
    };
  }

  const staged: Record<string, string> = { ...filesByPath };
  for (const entry of patches) {
    const applied = applyUnifiedPatchWithConflictDetection(
      staged[entry.filePath] ?? "",
      entry.patch,
      { expectedFilePath: entry.filePath, maxFuzzyOffset: options.maxFuzzyOffset ?? 5 },
    );
    if (!applied.success || typeof applied.patchedContent !== "string") {
      return {
        committed: false,
        rolledBack: true,
        updatedFiles: { ...filesByPath },
        failedFilePath: entry.filePath,
        details: verification.files,
      };
    }
    staged[entry.filePath] = applied.patchedContent;
  }

  return {
    committed: true,
    rolledBack: false,
    updatedFiles: staged,
    details: verification.files,
  };
}
