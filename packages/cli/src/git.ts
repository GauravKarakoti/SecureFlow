/**
 * Git access for the pre-commit hook and incremental branch scanning.
 *
 * The one thing this module exists to get right: a pre-commit hook must check
 * **staged content**, not what happens to be on disk. The previous
 * implementation asked git for the staged *paths* and then read those paths
 * from the working tree, which is a different thing and lets a secret through:
 *
 *     echo 'console.log(process.env.AWS_SECRET_ACCESS_KEY);' >> src/debug.ts
 *     git add src/debug.ts        # the secret is staged
 *     sed -i '' '$d' src/debug.ts # tidy the working tree, forget to re-stage
 *     git commit -m "wip"         # ✅ SecureFlow scan passed.
 *
 * The commit contains the logged secret; the scanner read the clean working
 * tree. "Stage a chunk, keep editing" is the ordinary `git add -p` workflow, so
 * this is not a corner case, and it fails in the direction that lets secrets
 * through (#593).
 *
 * The inverse is just as bad: unstaged debug code blocks a commit that does not
 * contain it, which teaches people to reach for `--no-verify`.
 */

import { execFileSync } from "child_process";
import path from "path";
import { decodeTextBuffer } from "./encoding.js";

/**
 * Buffer ceiling for git output.
 *
 * `execSync` defaults to 1 MB. A commit touching enough files overflowed it,
 * and the catch block then printed "Are you in a git repository?" — which was
 * not the problem, and blocked the commit for a reason nobody could act on.
 */
const MAX_GIT_BUFFER = 64 * 1024 * 1024;

/** A problem with the repository or the git invocation, not with the content. */
export class GitError extends Error {
  constructor(
    message: string,
    readonly cause?: unknown,
  ) {
    super(message);
    this.name = "GitError";
  }
}

function git(args: string[], cwd?: string): string {
  return execFileSync("git", args, {
    encoding: "utf-8",
    maxBuffer: MAX_GIT_BUFFER,
    cwd,
    stdio: ["pipe", "pipe", "pipe"],
  });
}

/** Whether the directory is inside a git work tree. */
export function isGitRepository(cwd?: string): boolean {
  try {
    return git(["rev-parse", "--is-inside-work-tree"], cwd).trim() === "true";
  } catch {
    return false;
  }
}

/** Whether the directory is inside a shallow git repository. */
export function isShallowRepository(cwd?: string): boolean {
  try {
    return git(["rev-parse", "--is-shallow-repository"], cwd).trim() === "true";
  } catch {
    return false;
  }
}

/** Check whether the reference has a tree available for diffing. */
export function refExists(ref: string, cwd?: string): boolean {
  try {
    git(["rev-parse", "--verify", "--end-of-options", `${ref}^{tree}`], cwd);
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolves the common ancestor (merge base) between `ref` and `HEAD`.
 * Provides clear errors for invalid refs, unborn `HEAD`, and shallow clones
 * missing ancestor history (#2732).
 */
export function resolveMergeBaseSince(ref: string, cwd?: string): string {
  if (!isGitRepository(cwd)) {
    throw new GitError("Not a git repository (or git is not on PATH).");
  }

  const trimmedRef = ref?.trim();
  if (!trimmedRef) {
    throw new GitError("--since requires a git reference (e.g. --since origin/main).");
  }

  if (!refExists(trimmedRef, cwd)) {
    if (isShallowRepository(cwd)) {
      throw new GitError(
        `Git reference "${trimmedRef}" does not exist. Shallow clone history is missing — fetch deeper git history (e.g. \`git fetch --unshallow\` or increase fetch depth) to diff against "${trimmedRef}".`,
      );
    }
    throw new GitError(`Git reference "${trimmedRef}" does not exist.`);
  }

  try {
    const mergeBase = git(["merge-base", "--", trimmedRef, "HEAD"], cwd).trim();
    if (mergeBase) {
      return mergeBase;
    }
  } catch (error) {
    if (!refExists("HEAD", cwd)) {
      throw new GitError(
        `Cannot compute merge base for "${trimmedRef}" because HEAD has no commits yet.`,
        error,
      );
    }
    if (isShallowRepository(cwd)) {
      throw new GitError(
        `Cannot determine merge base between "${trimmedRef}" and HEAD in a shallow clone because commit history is missing. Fetch deeper git history (e.g. \`git fetch --unshallow\` or increase fetch depth) and retry.`,
        error,
      );
    }
    throw new GitError(`No common merge base found between "${trimmedRef}" and HEAD.`, error);
  }

  throw new GitError(`No common merge base found between "${trimmedRef}" and HEAD.`);
}

/** Returns the absolute root directory of the current git repository. */
export function getRepoRoot(cwd?: string): string {
  try {
    return git(["rev-parse", "--show-toplevel"], cwd).trim();
  } catch {
    return cwd || process.cwd();
  }
}

/**
 * Paths staged for commit.
 *
 * `-z` is what makes this correct for real repositories. Without it git honours
 * `core.quotePath`, which defaults to **true**, so a staged `src/café.ts` comes
 * back as the literal 15 characters `"src/caf\303\251.ts"` — quotes and octal
 * escapes included. `path.resolve` then built a path that does not exist,
 * `existsSync` returned false, and the file was skipped with no warning and no
 * non-zero exit. The same applied to any path containing a space or a `"`.
 *
 * `--diff-filter=ACMR` drops deletions, which have no staged content to read,
 * and keeps renames, which do.
 */
export function getStagedFiles(cwd?: string): string[] {
  let output: string;

  try {
    output = git(["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"], cwd);
  } catch (error) {
    throw new GitError(
      isGitRepository(cwd)
        ? "Could not list staged files. `git diff --cached` failed."
        : "Not a git repository (or git is not on PATH).",
      error,
    );
  }

  // NUL-separated, with a trailing separator on a non-empty list.
  return output.split("\u0000").filter((entry) => entry.length > 0);
}

/**
 * Files added, copied, modified, or renamed between the merge base of `(ref, HEAD)`
 * and the current working tree. Deletions are dropped (--diff-filter=ACMR).
 *
 * Using the merge base avoids reporting changes that occurred only on the target
 * branch tip after the current branch diverged (#2732).
 *
 * Throws GitError with clear message when the directory is not a git repo,
 * the ref does not exist, or shallow clone history prevents finding a merge base.
 */
export function getChangedFilesSince(ref: string, cwd?: string): string[] {
  const mergeBase = resolveMergeBaseSince(ref, cwd);

  let output: string;
  try {
    output = git(["diff", "--name-only", "-z", "--diff-filter=ACMR", mergeBase], cwd);
  } catch (error) {
    throw new GitError(`Could not list files changed since "${ref}". \`git diff\` failed.`, error);
  }

  // NUL-separated, with a trailing separator on a non-empty list.
  return output.split("\u0000").filter((entry) => entry.length > 0);
}

/**
 * The staged content of `path` — the bytes that will actually be committed.
 *
 * `git show :<path>` reads the index entry, which is the whole point. Returns
 * null when the blob cannot be read (a conflicted entry, a submodule pointer,
 * a symlink), so the caller can report it rather than treat it as clean.
 */
export function readStagedContent(path: string, cwd?: string): string | null {
  try {
    const raw = execFileSync("git", ["show", `:${path}`], {
      maxBuffer: MAX_GIT_BUFFER,
      cwd,
      stdio: ["pipe", "pipe", "pipe"],
    }) as Buffer | string;
    if (typeof raw === "string") {
      return raw;
    }
    const decoded = decodeTextBuffer(raw);
    if (decoded.isBinary || decoded.text === null) {
      // Preserve binary detection downstream so binary files are marked skipped cleanly.
      return raw.toString("utf-8").includes("\u0000") ? raw.toString("utf-8") : "\u0000";
    }
    return decoded.text;
  } catch {
    return null;
  }
}

/**
 * Raw-byte equivalent of {@link readStagedContent} so UTF-16LE/BE and UTF-8
 * BOM staged blobs can be decoded accurately without UTF-8 replacement garbling.
 */
export function readStagedBuffer(path: string, cwd?: string): Buffer | null {
  try {
    return execFileSync("git", ["show", `:${path}`], {
      maxBuffer: MAX_GIT_BUFFER,
      cwd,
      stdio: ["pipe", "pipe", "pipe"],
    });
  } catch {
    return null;
  }
}

/**
 * Detects the currently checked out branch name, or null if detached or outside git repository.
 */
export function getCurrentBranch(cwd?: string): string | null {
  try {
    const branch = git(["rev-parse", "--abbrev-ref", "HEAD"], cwd).trim();
    return branch === "HEAD" || branch.length === 0 ? null : branch;
  } catch {
    return null;
  }
}

/**
 * Returns the entire staged diff (`git diff --cached`).
 */
export function getStagedDiff(cwd?: string): string {
  try {
    return git(["diff", "--cached"], cwd);
  } catch (error) {
    throw new GitError(
      isGitRepository(cwd)
        ? "Could not get staged diff. `git diff --cached` failed."
        : "Not a git repository (or git is not on PATH).",
      error,
    );
  }
}

/**
 * Parses added/modified 1-based line numbers from a `-U0` unified git diff output.
 */
export function parseDiffAddedLineNumbers(diffOutput: string): Set<number> {
  const lineNumbers = new Set<number>();
  if (!diffOutput) {
    return lineNumbers;
  }
  const lines = diffOutput.split(/\r?\n/);
  for (const line of lines) {
    const match = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (match) {
      const start = parseInt(match[1]!, 10);
      const count = match[2] !== undefined ? parseInt(match[2]!, 10) : 1;
      for (let i = 0; i < count; i++) {
        lineNumbers.add(start + i);
      }
    }
  }
  return lineNumbers;
}

/**
 * Returns the set of line numbers in the staged version of `filePath` that were added or modified
 * in the staged diff (`git diff --cached -U0`).
 * Used to focus `--staged` scans strictly on the lines introduced or modified in the current staged changes (#2020).
 */
export function getStagedDiffLineNumbers(filePath: string, cwd?: string): Set<number> {
  try {
    const diffOutput = git(["diff", "--cached", "-U0", "--", filePath], cwd);
    return parseDiffAddedLineNumbers(diffOutput);
  } catch {
    // If diff inspection fails, return empty set
    return new Set<number>();
  }
}

/**
 * Returns the set of line numbers in `filePath` added or modified relative to
 * the merge base of `(ref, HEAD)`, or `null` if diff inspection fails (#2732).
 */
export function getDiffLineNumbersSince(
  ref: string,
  filePath: string,
  cwd?: string,
  resolvedMergeBase?: string,
): Set<number> | null {
  try {
    const base = resolvedMergeBase || resolveMergeBaseSince(ref, cwd);
    const diffOutput = git(["diff", "-U0", base, "--", filePath], cwd);
    return parseDiffAddedLineNumbers(diffOutput);
  } catch {
    return null;
  }
}

/**
 * Resolves the absolute directory where Git hooks are located for the repository.
 * Queries `git rev-parse --git-path hooks`, falling back to `<repoRoot>/.git/hooks`.
 */
export function getGitHooksDir(cwd?: string): string {
  const repoRoot = getRepoRoot(cwd);
  try {
    const rawPath = git(["rev-parse", "--git-path", "hooks"], cwd).trim();
    if (rawPath) {
      return path.isAbsolute(rawPath) ? rawPath : path.resolve(repoRoot, rawPath);
    }
  } catch {
    // Fallback
  }
  return path.join(repoRoot, ".git", "hooks");
}
