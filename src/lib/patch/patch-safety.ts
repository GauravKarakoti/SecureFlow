import {
  evaluatePatchScopeGuard,
  type PatchScopeGuardOptions,
  type PatchScopeGuardResult,
  type PatchScopeViolation,
  type PatchScopeViolationCode,
} from "./patch-scope-guard";
import {
  executeAtomicMultiFilePatchBatch,
  type AtomicMultiFilePatchBatchResult,
  type AtomicPatchBatchEntry,
} from "./eol-atomic-batch-guard";

export { evaluatePatchScopeGuard };
export type {
  PatchScopeGuardOptions,
  PatchScopeGuardResult,
  PatchScopeViolation,
  PatchScopeViolationCode,
};

export type PatchViolationCode =
  | "EMPTY_PATCH"
  | "PATH_TRAVERSAL"
  | "ABSOLUTE_PATH"
  | "UNSAFE_FILE_MODE"
  | "BINARY_PATCH"
  | "HUNK_COUNT_MISMATCH"
  | "TARGET_PATH_MISMATCH"
  | "OUT_OF_WINDOW_EDIT"
  | "EXCESSIVE_DELETION";

export interface PatchSafetyViolation {
  code: PatchViolationCode;
  message: string;
  hunkIndex?: number;
}

export interface VerifyPatchSafetyOptions {
  expectedPath?: string;
  targetLine?: number;
  windowRadius?: number;
  maxDeletedLines?: number;
}

export interface PatchSafetyResult {
  safe: boolean;
  violations: PatchSafetyViolation[];
  hunkCount: number;
  addedLines: number;
  deletedLines: number;
  paths: string[];
}

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

function normalizeDiffPath(raw: string): string {
  return raw.replace(/^[ab]\//, "").trim();
}

function isUnsafePath(p: string): PatchViolationCode | null {
  if (!p || p === "/dev/null") return null;
  if (p.startsWith("/") || /^[a-zA-Z]:[\\/]/.test(p)) {
    return "ABSOLUTE_PATH";
  }
  const segments = p.replace(/\\/g, "/").split("/");
  if (segments.includes("..")) {
    return "PATH_TRAVERSAL";
  }
  return null;
}

export function verifyUnifiedPatchSafety(
  patchDiff: string,
  options: VerifyPatchSafetyOptions = {},
): PatchSafetyResult {
  if (!patchDiff || !patchDiff.trim()) {
    return {
      safe: false,
      violations: [{ code: "EMPTY_PATCH", message: "Patch diff is empty" }],
      hunkCount: 0,
      addedLines: 0,
      deletedLines: 0,
      paths: [],
    };
  }

  const lines = patchDiff.replace(/\r\n?/g, "\n").split("\n");
  const violations: PatchSafetyViolation[] = [];
  const paths = new Set<string>();
  let hunkCount = 0;
  let addedLines = 0;
  let deletedLines = 0;

  let i = 0;
  while (i < lines.length) {
    const line = lines[i]!;

    if (/^GIT binary patch\b/i.test(line) || /^Binary files\b/i.test(line)) {
      violations.push({ code: "BINARY_PATCH", message: "Binary patches are not permitted" });
      i += 1;
      continue;
    }

    if (/^(?:new file mode|deleted file mode|old mode|new mode)\s+120000\b/.test(line)) {
      violations.push({
        code: "UNSAFE_FILE_MODE",
        message: "Symlink mode (120000) mutations are not permitted",
      });
      i += 1;
      continue;
    }

    if (line.startsWith("--- ") || line.startsWith("+++ ")) {
      const rawPath = line.slice(4).split("\t")[0]!.trim();
      const norm = normalizeDiffPath(rawPath);
      if (norm && norm !== "/dev/null") {
        paths.add(norm);
        const pathErr = isUnsafePath(norm);
        if (pathErr) {
          violations.push({
            code: pathErr,
            message: `Unsafe patch target path "${norm}"`,
          });
        }
      }
      i += 1;
      continue;
    }

    const hunkMatch = HUNK_HEADER_RE.exec(line);
    if (hunkMatch) {
      const hunkIndex = hunkCount;
      hunkCount += 1;
      const oldStart = Number(hunkMatch[1]);
      const expectedOld = hunkMatch[2] !== undefined ? Number(hunkMatch[2]) : 1;
      const expectedNew = hunkMatch[4] !== undefined ? Number(hunkMatch[4]) : 1;

      if (typeof options.targetLine === "number" && typeof options.windowRadius === "number") {
        const hunkEnd = oldStart + Math.max(0, expectedOld - 1);
        const minAllowed = options.targetLine - options.windowRadius;
        const maxAllowed = options.targetLine + options.windowRadius;
        if (hunkEnd < minAllowed || oldStart > maxAllowed) {
          violations.push({
            code: "OUT_OF_WINDOW_EDIT",
            message: `Hunk at line ${oldStart} falls outside target line ${options.targetLine} ± ${options.windowRadius}`,
            hunkIndex,
          });
        }
      }

      let actualOld = 0;
      let actualNew = 0;
      i += 1;

      while (i < lines.length) {
        const bodyLine = lines[i]!;
        if (
          HUNK_HEADER_RE.test(bodyLine) ||
          bodyLine.startsWith("diff --git ") ||
          bodyLine.startsWith("--- ") ||
          bodyLine.startsWith("+++ ")
        ) {
          break;
        }
        if (bodyLine === "\\ No newline at end of file") {
          i += 1;
          continue;
        }
        if (bodyLine.startsWith("-")) {
          actualOld += 1;
          deletedLines += 1;
        } else if (bodyLine.startsWith("+")) {
          actualNew += 1;
          addedLines += 1;
        } else if (bodyLine.startsWith(" ")) {
          actualOld += 1;
          actualNew += 1;
        } else if (bodyLine === "" && i === lines.length - 1) {
          i += 1;
          break;
        } else {
          break;
        }
        i += 1;
      }

      if (actualOld !== expectedOld || actualNew !== expectedNew) {
        violations.push({
          code: "HUNK_COUNT_MISMATCH",
          message: `Hunk #${hunkIndex + 1} header expects -${expectedOld}/+${expectedNew} lines, got -${actualOld}/+${actualNew}`,
          hunkIndex,
        });
      }
      continue;
    }

    i += 1;
  }

  if (options.expectedPath && paths.size > 0) {
    const normalizedExpected = options.expectedPath
      .replace(/\\/g, "/")
      .replace(/^(?:\.\/|\/)+/, "");
    for (const p of paths) {
      if (p.replace(/\\/g, "/").replace(/^(?:\.\/|\/)+/, "") !== normalizedExpected) {
        violations.push({
          code: "TARGET_PATH_MISMATCH",
          message: `Patch targets "${p}" instead of expected "${normalizedExpected}"`,
        });
      }
    }
  }

  if (typeof options.maxDeletedLines === "number" && deletedLines > options.maxDeletedLines) {
    violations.push({
      code: "EXCESSIVE_DELETION",
      message: `Patch deletes ${deletedLines} lines, exceeding maxDeletedLines (${options.maxDeletedLines})`,
    });
  }

  return {
    safe: violations.length === 0,
    violations,
    hunkCount,
    addedLines,
    deletedLines,
    paths: Array.from(paths),
  };
}

export function verifyRemediationPatchWithScope(
  patch: string,
  options: VerifyPatchSafetyOptions & PatchScopeGuardOptions = {},
): {
  safety: PatchSafetyResult;
  scope: PatchScopeGuardResult;
  overallAllowed: boolean;
} {
  const safety = verifyUnifiedPatchSafety(patch, options);
  const scope = evaluatePatchScopeGuard(patch, options);
  return {
    safety,
    scope,
    overallAllowed: safety.safe && scope.allowed,
  };
}

/**
 * Verifies safety and atomically applies a multi-file patch batch, rolling back
 * every file using its SHA-256 pre-image manifest on any conflict (#3378).
 */
export function verifyAndApplyAtomicPatchBatch(
  entries: readonly AtomicPatchBatchEntry[],
  options?: {
    allowWhitespaceTolerance?: boolean;
    preserveEol?: boolean;
    maxFuzzyOffset?: number;
  },
): AtomicMultiFilePatchBatchResult {
  return executeAtomicMultiFilePatchBatch(entries, options);
}
