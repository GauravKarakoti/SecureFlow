/**
 * Tailored Git History Rewrite Guidance for Leaked Secrets (#3003)
 *
 * Removing a secret in a follow-up commit leaves it in git history.
 * This module builds copy-paste commands for git filter-repo and BFG using
 * the sanitized file path (never the raw secret value), always placing
 * credential rotation first and warning that rewriting history does not undo exposure.
 */

import { maskSecrets } from "@/lib/armor/secret-masking";
import {
  verifySecretRemovedFromHistory,
  type HistoryRewriteVerificationResult,
  type RefSecretScanEntry,
} from "./urgency-rewrite-verifier";

export interface SecretHistoryRewriteStep {
  stepNumber: number;
  title: string;
  description: string;
  commands?: string[];
}

export interface SecretHistoryRewriteGuidance {
  filePath: string;
  baseName: string;
  warning: string;
  gitFilterRepoFileCommand: string;
  gitFilterRepoReplaceCommand: string;
  bfgFileCommand: string;
  bfgReplaceCommand: string;
  cleanupGcCommand: string;
  forcePushCommand: string;
  steps: SecretHistoryRewriteStep[];
}

const SECRET_FINDING_TYPE_REGEX =
  /\b(SECRET|CREDENTIAL|TOKEN|PRIVATE_KEY|SEED_PHRASE|WALLET_KEY)\b/i;

export function isSecretFindingType(findingType: string | null | undefined): boolean {
  if (!findingType) return false;
  return SECRET_FINDING_TYPE_REGEX.test(findingType.trim());
}

/**
 * Strips line/column suffixes, masks any secret-like literals, and returns a
 * normalized repo-relative path safe for display and shell command templates.
 */
export function sanitizeHistoryTargetPath(fileLocation: string | null | undefined): string {
  const raw = (fileLocation ?? "").trim();
  if (!raw) return ".env";

  // Strip trailing :line or :line-line location suffixes
  const withoutLines = raw.replace(/:(\d+)(?:-(\d+))?$/, "").trim();
  const normalizedSlashes = withoutLines.replace(/\\/g, "/").replace(/^\.?\//, "");
  const masked = maskSecrets(normalizedSlashes)
    .replace(/[\r\n\0`]/g, "")
    .trim();

  return masked.length > 0 ? masked : ".env";
}

export function shellQuoteSingle(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function fileBaseName(filePath: string): string {
  const parts = filePath.split("/").filter(Boolean);
  return parts[parts.length - 1] ?? filePath;
}

export function buildSecretHistoryRewriteGuidance(input: {
  fileLocation: string | null | undefined;
}): SecretHistoryRewriteGuidance {
  const filePath = sanitizeHistoryTargetPath(input.fileLocation);
  const baseName = fileBaseName(filePath);
  const quotedPath = shellQuoteSingle(filePath);
  const quotedBaseName = shellQuoteSingle(baseName);

  const warning =
    "Rewriting git history does NOT undo exposure if the commit was already pushed, forked, mirrored, or captured by CI/logs.";

  const gitFilterRepoFileCommand = `git filter-repo --invert-paths --path ${quotedPath} --force`;
  const gitFilterRepoReplaceCommand = `git filter-repo --replace-text replacements.txt --force`;
  const bfgFileCommand = `bfg --delete-files ${quotedBaseName} repo.git`;
  const bfgReplaceCommand = `bfg --replace-text replacements.txt repo.git`;
  const cleanupGcCommand = `git reflog expire --expire=now --all && git gc --prune=now --aggressive`;
  const forcePushCommand = `git push --force-with-lease --all && git push --force-with-lease --tags`;

  const steps: SecretHistoryRewriteStep[] = [
    {
      stepNumber: 1,
      title: "Rotate and revoke the secret first",
      description:
        "Immediately revoke and rotate the exposed credential at the provider before rewriting history. Anyone who pulled, forked, or scraped the commit may still hold the old secret.",
    },
    {
      stepNumber: 2,
      title: "Rewrite git history (git filter-repo or BFG)",
      description: `Remove ${filePath} from every commit, or scrub only the secret string using an untracked local replacements.txt file (format: <EXPOSED_VALUE>==>***REMOVED*** — never commit replacements.txt).`,
      commands: [
        gitFilterRepoFileCommand,
        gitFilterRepoReplaceCommand,
        bfgFileCommand,
        bfgReplaceCommand,
        cleanupGcCommand,
      ],
    },
    {
      stepNumber: 3,
      title: "Force-push and coordinate with collaborators",
      description:
        "Force-push all rewritten branches and tags, then notify everyone with a clone to re-clone (or reset local branches with git fetch origin && git reset --hard origin/<branch>) so stale commits are not pushed back.",
      commands: [forcePushCommand],
    },
    {
      stepNumber: 4,
      title: "Clear caches and re-verify",
      description:
        "Purge CI/CD artifact caches, PR check caches, and mirrors where the old commit may be cached. Contact GitHub Support if commit views remain cached by SHA, then run secureflow history to confirm history is clean.",
    },
  ];

  return {
    filePath,
    baseName,
    warning,
    gitFilterRepoFileCommand,
    gitFilterRepoReplaceCommand,
    bfgFileCommand,
    bfgReplaceCommand,
    cleanupGcCommand,
    forcePushCommand,
    steps,
  };
}

/**
 * Formats compact Markdown guidance suitable for PR comments and exports.
 */
export function renderSecretHistoryRewriteMarkdown(
  fileLocation: string | null | undefined,
): string {
  const g = buildSecretHistoryRewriteGuidance({ fileLocation });
  return [
    `<details>`,
    `<summary><b>🧹 History Rewrite Guidance (Rotate First)</b></summary>`,
    ``,
    `> ⚠️ **${g.warning}**`,
    ``,
    `1. **${g.steps[0]!.title}:** ${g.steps[0]!.description}`,
    `2. **${g.steps[1]!.title}:**`,
    `   - Purge \`${g.filePath}\` with \`git filter-repo\`: \`${g.gitFilterRepoFileCommand}\``,
    `   - Or purge by file name with \`BFG\`: \`${g.bfgFileCommand}\``,
    `   - Or scrub a specific literal via untracked \`replacements.txt\`: \`${g.gitFilterRepoReplaceCommand}\` or \`${g.bfgReplaceCommand}\``,
    `   - Prune local reflogs: \`${g.cleanupGcCommand}\``,
    `3. **${g.steps[2]!.title}:** Run \`${g.forcePushCommand}\` and have collaborators re-clone or hard-reset so old commits are not re-pushed.`,
    `4. **${g.steps[3]!.title}:** ${g.steps[3]!.description}`,
    ``,
    `</details>`,
  ].join("\n");
}

export function verifySecretRemovedFromRefs(
  secretFingerprint: string,
  scannedRefs: readonly RefSecretScanEntry[],
): HistoryRewriteVerificationResult {
  return verifySecretRemovedFromHistory(secretFingerprint, scannedRefs);
}
