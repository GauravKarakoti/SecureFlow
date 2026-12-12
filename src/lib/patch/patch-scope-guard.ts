/**
 * Deterministic remediation patch safety & scope-drift guard (#2747).
 */

export type PatchScopeViolationCode =
  | "SCOPE_TARGET_DRIFT"
  | "SCOPE_PATH_TRAVERSAL"
  | "SCOPE_HUNK_BUDGET_EXCEEDED"
  | "SCOPE_LINE_DELTA_EXCEEDED"
  | "FORBIDDEN_SECURITY_BYPASS";

export interface PatchScopeViolation {
  code: PatchScopeViolationCode;
  lineNumber?: number;
  message: string;
}

export interface PatchScopeGuardOptions {
  allowedFiles?: readonly string[];
  maxHunks?: number;
  maxAddedLines?: number;
}

export interface PatchScopeGuardResult {
  allowed: boolean;
  violations: PatchScopeViolation[];
  touchedFiles: string[];
  hunkCount: number;
  addedLineCount: number;
}

const FORBIDDEN_BYPASS_PATTERNS: Array<{ id: string; regex: RegExp }> = [
  { id: "eslint-disable", regex: /\beslint-disable(?:-next-line|-line)?\b/ },
  { id: "ts-ignore", regex: /@ts-(?:ignore|nocheck)\b/ },
  { id: "rejectUnauthorized-false", regex: /\brejectUnauthorized\s*:\s*false\b/ },
  { id: "tls-disable", regex: /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]/ },
  { id: "git-no-verify", regex: /--no-verify\b/ },
];

function normalizePatchPath(p: string): string {
  return p
    .trim()
    .replace(/^[ab]\//, "")
    .replace(/\\/g, "/")
    .replace(/^\.\//, "");
}

export function evaluatePatchScopeGuard(
  patch: string,
  options: PatchScopeGuardOptions = {},
): PatchScopeGuardResult {
  const violations: PatchScopeViolation[] = [];
  const touchedSet = new Set<string>();
  const lines = patch.split(/\r?\n/);

  let hunkCount = 0;
  let addedLineCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (line.startsWith("--- ") || line.startsWith("+++ ")) {
      const rawPath = line.slice(4).trim();
      if (rawPath && rawPath !== "/dev/null") {
        const normalized = normalizePatchPath(rawPath);
        if (normalized.includes("..") || normalized.startsWith("/")) {
          violations.push({
            code: "SCOPE_PATH_TRAVERSAL",
            lineNumber: i + 1,
            message: `Unsafe path traversal or absolute path in patch header: ${rawPath}`,
          });
        }
        touchedSet.add(normalized);
      }
      continue;
    }

    if (line.startsWith("@@ ")) {
      hunkCount += 1;
      continue;
    }

    if (line.startsWith("+") && !line.startsWith("+++")) {
      addedLineCount += 1;
      const content = line.slice(1);
      for (const pattern of FORBIDDEN_BYPASS_PATTERNS) {
        if (pattern.regex.test(content)) {
          violations.push({
            code: "FORBIDDEN_SECURITY_BYPASS",
            lineNumber: i + 1,
            message: `Remediation patch introduces forbidden bypass pattern (${pattern.id}).`,
          });
        }
      }
    }
  }

  const touchedFiles = Array.from(touchedSet);
  if (options.allowedFiles && options.allowedFiles.length > 0) {
    const allowedSet = new Set(options.allowedFiles.map(normalizePatchPath));
    for (const file of touchedFiles) {
      if (!allowedSet.has(file)) {
        violations.push({
          code: "SCOPE_TARGET_DRIFT",
          message: `Patch modifies out-of-scope file "${file}".`,
        });
      }
    }
  }

  if (typeof options.maxHunks === "number" && hunkCount > options.maxHunks) {
    violations.push({
      code: "SCOPE_HUNK_BUDGET_EXCEEDED",
      message: `Patch contains ${hunkCount} hunks, exceeding maxHunks (${options.maxHunks}).`,
    });
  }

  if (
    typeof options.maxAddedLines === "number" &&
    addedLineCount > options.maxAddedLines
  ) {
    violations.push({
      code: "SCOPE_LINE_DELTA_EXCEEDED",
      message: `Patch adds ${addedLineCount} lines, exceeding maxAddedLines (${options.maxAddedLines}).`,
    });
  }

  return {
    allowed: violations.length === 0,
    violations,
    touchedFiles,
    hunkCount,
    addedLineCount,
  };
}
