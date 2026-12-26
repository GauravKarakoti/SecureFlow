import path from "node:path";

export type PathGuardReason =
  | "NULL_BYTE_DETECTED"
  | "PATH_TRAVERSAL_BLOCKED"
  | "PROTECTED_PATH_BLOCKED";

export interface PathValidationResult {
  valid: boolean;
  normalizedRelativePath?: string;
  reason?: PathGuardReason;
}

const DEFAULT_PROTECTED_PREFIXES = [".git/", ".git", ".env", "node_modules/"];

export function validatePatchTargetPath(
  repoRoot: string,
  targetPath: string,
  blockedPrefixes: readonly string[] = DEFAULT_PROTECTED_PREFIXES,
): PathValidationResult {
  if (!targetPath || targetPath.includes("\0")) {
    return { valid: false, reason: "NULL_BYTE_DETECTED" };
  }

  const normalizedInput = targetPath.replace(/\\/g, "/").trim();
  if (path.posix.isAbsolute(normalizedInput) || /^[A-Za-z]:\//.test(normalizedInput)) {
    return { valid: false, reason: "PATH_TRAVERSAL_BLOCKED" };
  }

  const resolvedRoot = path.posix.resolve("/", repoRoot.replace(/\\/g, "/"));
  const resolvedTarget = path.posix.resolve(resolvedRoot, normalizedInput);
  const relative = path.posix.relative(resolvedRoot, resolvedTarget);

  if (!relative || relative.startsWith("..") || path.posix.isAbsolute(relative)) {
    return { valid: false, reason: "PATH_TRAVERSAL_BLOCKED" };
  }

  const lowerRel = relative.toLowerCase();
  for (const prefix of blockedPrefixes) {
    const normPrefix = prefix.toLowerCase();
    if (
      lowerRel === normPrefix ||
      lowerRel.startsWith(normPrefix.endsWith("/") ? normPrefix : `${normPrefix}/`) ||
      lowerRel.split("/").some((seg) => seg === normPrefix.replace(/\/$/, ""))
    ) {
      return { valid: false, reason: "PROTECTED_PATH_BLOCKED" };
    }
  }

  return {
    valid: true,
    normalizedRelativePath: relative,
  };
}

export interface TransactionalBatchResult<T> {
  committed: boolean;
  rolledBack: boolean;
  updatedFiles: Record<string, string>;
  blockedPathReason?: PathGuardReason;
  failedFilePath?: string;
  details: T[];
}
