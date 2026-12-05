import fs from "fs";
import path from "path";
import { isGitRepository, getGitHooksDir, getRepoRoot } from "./git.js";
import { isValidFailOnSeverity } from "./scanner.js";

export const HOOK_MARKER = "secureflow-pre-commit-hook-v1";
export const HOOK_BLOCK_START = `# >>> SecureFlow pre-commit hook (${HOOK_MARKER})`;
export const HOOK_BLOCK_END = "# <<< SecureFlow pre-commit hook";
export const BACKUP_SUFFIX = ".secureflow.bak";

export function buildHookBlock(severity?: string): string {
  const normalizedSeverity = severity ? severity.trim().toUpperCase() : undefined;
  const failOnFlag = normalizedSeverity ? ` --fail-on ${normalizedSeverity}` : "";

  return [
    HOOK_BLOCK_START,
    "# Automatically scans staged changes to block secrets before commit (#2143, #2364).",
    "# Explicit logged bypass: SECUREFLOW_SKIP=1 git commit ... (or git commit --no-verify)",
    'if [ "${SECUREFLOW_SKIP:-}" = "1" ] || [ "${SECUREFLOW_SKIP:-}" = "true" ]; then',
    '  echo "⚠️  [SecureFlow] Pre-commit scan bypassed via SECUREFLOW_SKIP=${SECUREFLOW_SKIP}." >&2',
    "  exit 0",
    "fi",
    "if command -v secureflow-cli >/dev/null 2>&1; then",
    `  secureflow-cli scan --staged${failOnFlag} "$@" || exit $?`,
    "elif command -v secureflow >/dev/null 2>&1; then",
    `  secureflow scan --staged${failOnFlag} "$@" || exit $?`,
    'elif [ -f "./node_modules/.bin/secureflow" ]; then',
    `  ./node_modules/.bin/secureflow scan --staged${failOnFlag} "$@" || exit $?`,
    'elif [ -f "./node_modules/.bin/secureflow.cmd" ]; then',
    `  ./node_modules/.bin/secureflow.cmd scan --staged${failOnFlag} "$@" || exit $?`,
    "else",
    `  npx --no-install secureflow scan --staged${failOnFlag} "$@" || exit $?`,
    "fi",
    HOOK_BLOCK_END,
  ].join("\n");
}

export const DEFAULT_PRE_COMMIT_SCRIPT = `#!/bin/sh\n${buildHookBlock()}\n`;

export interface HookInstallOptions {
  cwd?: string;
  force?: boolean;
  dryRun?: boolean;
  severity?: string | undefined;
  husky?: boolean | undefined;
}

export interface HookUninstallOptions {
  cwd?: string;
  dryRun?: boolean;
  husky?: boolean | undefined;
}

export interface HookResult {
  success: boolean;
  message: string;
  hookPath?: string | undefined;
  backupPath?: string | undefined;
  mode?: "husky" | "git-hooks" | undefined;
}

function resolveTargetHookLocation(
  cwd: string,
  husky?: boolean,
): { hooksDir: string; hookPath: string; mode: "husky" | "git-hooks" } {
  const repoRoot = getRepoRoot(cwd);
  const huskyDir = path.join(repoRoot, ".husky");
  const huskyPreCommit = path.join(huskyDir, "pre-commit");
  const gitHooksDir = getGitHooksDir(cwd);

  const normalizedGitHooks = path.resolve(gitHooksDir);
  const normalizedHuskyDir = path.resolve(huskyDir);
  const hooksDirIsInsideHusky =
    normalizedGitHooks === normalizedHuskyDir ||
    normalizedGitHooks.startsWith(`${normalizedHuskyDir}${path.sep}`);

  const useHusky =
    husky === true ||
    (husky !== false &&
      fs.existsSync(huskyDir) &&
      (fs.existsSync(huskyPreCommit) || hooksDirIsInsideHusky));

  if (useHusky) {
    return { hooksDir: huskyDir, hookPath: huskyPreCommit, mode: "husky" };
  }

  return {
    hooksDir: gitHooksDir,
    hookPath: path.join(gitHooksDir, "pre-commit"),
    mode: "git-hooks",
  };
}

const FENCED_BLOCK_REGEX = new RegExp(
  `\\n?${escapeRegex(HOOK_BLOCK_START)}[\\s\\S]*?${escapeRegex(HOOK_BLOCK_END)}\\n?`,
  "g",
);

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function hasSecureFlowHook(content: string): boolean {
  return (
    content.includes(HOOK_BLOCK_START) ||
    content.includes(HOOK_MARKER) ||
    (content.includes("secureflow") && content.includes("--staged"))
  );
}

function stripSecureFlowBlock(content: string): { remaining: string; hadFencedBlock: boolean } {
  if (!content.includes(HOOK_BLOCK_START)) {
    return { remaining: content, hadFencedBlock: false };
  }
  const stripped = content
    .replace(FENCED_BLOCK_REGEX, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trimEnd();
  return {
    remaining: stripped.length > 0 ? `${stripped}\n` : "",
    hadFencedBlock: true,
  };
}

function hasNonShebangContent(content: string): boolean {
  return content
    .split(/\r?\n/)
    .some((line) => line.trim().length > 0 && !line.trim().startsWith("#!"));
}

/**
 * Installs the SecureFlow pre-commit hook into the active Git repository.
 * Never overwrites an existing hook; safely appends a fenced SecureFlow block
 * so existing hook logic is preserved (#2143).
 */
export async function installHook(options: HookInstallOptions = {}): Promise<HookResult> {
  const cwd = options.cwd ?? process.cwd();

  if (!isGitRepository(cwd)) {
    return {
      success: false,
      message: "❌ [SecureFlow] Not a git repository (or git is not on PATH). Cannot install hook.",
    };
  }

  if (options.severity !== undefined && !isValidFailOnSeverity(options.severity)) {
    return {
      success: false,
      message: `❌ [SecureFlow] Invalid --severity "${options.severity}". Expected one of: CRITICAL, HIGH, MEDIUM, LOW, NONE.`,
    };
  }

  const { hooksDir, hookPath, mode } = resolveTargetHookLocation(cwd, options.husky);
  const backupPath = `${hookPath}${BACKUP_SUFFIX}`;
  const hookBlock = buildHookBlock(options.severity);

  if (fs.existsSync(hookPath)) {
    const existingContent = fs.readFileSync(hookPath, "utf-8");

    if (hasSecureFlowHook(existingContent)) {
      if (!options.force && !options.severity) {
        return {
          success: true,
          message: `ℹ️  [SecureFlow] Pre-commit hook is already configured at ${hookPath}. Bypass with: SECUREFLOW_SKIP=1 or git commit --no-verify`,
          hookPath,
          mode,
        };
      }

      if (existingContent.includes(HOOK_BLOCK_START)) {
        const { remaining } = stripSecureFlowBlock(existingContent);
        const separator = remaining.length === 0 || remaining.endsWith("\n") ? "" : "\n";
        const updated = `${remaining}${separator}${hookBlock}\n`;
        if (!options.dryRun) {
          fs.writeFileSync(hookPath, updated, { mode: 0o755 });
          try {
            fs.chmodSync(hookPath, 0o755);
          } catch {
            // Ignore chmod failures on non-POSIX platforms
          }
        }
        return {
          success: true,
          message: `✅ [SecureFlow] Updated pre-commit hook at ${hookPath} (existing hook content preserved). Bypass with: SECUREFLOW_SKIP=1 or git commit --no-verify`,
          hookPath,
          mode,
        };
      }

      return {
        success: true,
        message: `ℹ️  [SecureFlow] Pre-commit hook is already configured at ${hookPath}. Bypass with: SECUREFLOW_SKIP=1 or git commit --no-verify`,
        hookPath,
        mode,
      };
    }

    // Backup original foreign hook before appending SecureFlow block (#2364)
    const shouldCreateBackup = !fs.existsSync(backupPath);
    const separator = existingContent.endsWith("\n") ? "\n" : "\n\n";
    const updatedContent = `${existingContent}${separator}${hookBlock}\n`;

    if (!options.dryRun) {
      if (shouldCreateBackup) {
        fs.copyFileSync(hookPath, backupPath);
      }
      fs.writeFileSync(hookPath, updatedContent, { mode: 0o755 });
      try {
        fs.chmodSync(hookPath, 0o755);
      } catch {
        // Ignore chmod failures on non-POSIX platforms
      }
    }

    return {
      success: true,
      message: `✅ [SecureFlow] Safely added pre-commit hook to existing ${hookPath} (existing hook content preserved). Bypass with: SECUREFLOW_SKIP=1 or git commit --no-verify`,
      hookPath,
      ...(shouldCreateBackup ? { backupPath } : {}),
      mode,
    };
  }

  if (!options.dryRun) {
    fs.mkdirSync(hooksDir, { recursive: true });
    fs.writeFileSync(hookPath, `#!/bin/sh\n\n${hookBlock}\n`, { mode: 0o755 });
    try {
      fs.chmodSync(hookPath, 0o755);
    } catch {
      // Ignore chmod failures on non-POSIX platforms
    }
  }

  return {
    success: true,
    message: `✅ [SecureFlow] Successfully installed pre-commit hook at ${hookPath}. Bypass with: SECUREFLOW_SKIP=1 or git commit --no-verify`,
    hookPath,
    mode,
  };
}

/**
 * Uninstalls the SecureFlow pre-commit hook while preserving any existing
 * non-SecureFlow hook content (#2143, #2364).
 */
export async function uninstallHook(options: HookUninstallOptions = {}): Promise<HookResult> {
  const cwd = options.cwd ?? process.cwd();

  if (!isGitRepository(cwd)) {
    return {
      success: false,
      message: "❌ [SecureFlow] Not a git repository (or git is not on PATH).",
    };
  }

  const { hookPath, mode } = resolveTargetHookLocation(cwd, options.husky);
  const backupPath = `${hookPath}${BACKUP_SUFFIX}`;

  const hasHook = fs.existsSync(hookPath);
  const hasBackup = fs.existsSync(backupPath);

  if (!hasHook && !hasBackup) {
    return {
      success: true,
      message: `ℹ️  [SecureFlow] No pre-commit hook found at ${hookPath}`,
      hookPath,
      mode,
    };
  }

  if (hasBackup) {
    if (!options.dryRun) {
      fs.copyFileSync(backupPath, hookPath);
      fs.unlinkSync(backupPath);
      try {
        fs.chmodSync(hookPath, 0o755);
      } catch {
        // Ignore chmod failures
      }
    }
    return {
      success: true,
      message: `✅ [SecureFlow] Restored previous pre-commit hook from backup at ${backupPath} (existing hook content preserved)`,
      hookPath,
      backupPath,
      mode,
    };
  }

  if (hasHook) {
    const content = fs.readFileSync(hookPath, "utf-8");

    if (content.includes(HOOK_BLOCK_START)) {
      const { remaining } = stripSecureFlowBlock(content);
      if (hasNonShebangContent(remaining)) {
        if (!options.dryRun) {
          fs.writeFileSync(hookPath, remaining, { mode: 0o755 });
        }
        return {
          success: true,
          message: `✅ [SecureFlow] Removed SecureFlow hook from ${hookPath} (existing hook content preserved)`,
          hookPath,
        };
      }

      if (!options.dryRun) {
        fs.unlinkSync(hookPath);
      }
      return {
        success: true,
        message: `✅ [SecureFlow] Successfully uninstalled pre-commit hook at ${hookPath}`,
        hookPath,
      };
    }

    if (!hasSecureFlowHook(content)) {
      return {
        success: true,
        message: `⚠️  [SecureFlow] Existing pre-commit hook at ${hookPath} was not created by SecureFlow. Left unchanged.`,
        hookPath,
      };
    }

    if (!options.dryRun) {
      fs.unlinkSync(hookPath);
    }
    return {
      success: true,
      message: `✅ [SecureFlow] Successfully uninstalled pre-commit hook at ${hookPath}`,
      hookPath,
    };
  }

  return {
    success: true,
    message: `ℹ️  [SecureFlow] Nothing to uninstall.`,
  };
}

export function printHookHelp(): void {
  console.log(`
SecureFlow CLI - Git Hook Manager

Usage:
  secureflow install-hook [options]
  secureflow uninstall-hook [options]
  secureflow hook <install|uninstall> [options]

Commands:
  install-hook    Install a Git pre-commit hook that scans staged files (preserves existing hooks)
  uninstall-hook  Uninstall the SecureFlow pre-commit hook (preserves existing hooks)

Options:
  --severity <level>  Minimum blocking severity (CRITICAL, HIGH, MEDIUM, LOW, NONE)
  --husky             Target .husky/pre-commit (default when .husky exists)
  --git-hooks         Target .git/hooks/pre-commit (ignore .husky directory)
  --force, -f         Update an existing SecureFlow hook block
  --dry-run           Simulate hook installation or uninstallation without writing files
  -h, --help          Show this help message
`);
}
