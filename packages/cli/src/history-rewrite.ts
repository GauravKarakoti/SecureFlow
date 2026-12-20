/**
 * Tailored Git History Rewrite Guidance for CLI Output (#3003)
 *
 * Generates copy-pasteable git filter-repo and BFG commands tailored to the
 * leaked file paths (never including secret values), puts secret rotation
 * first, includes force-push coordination & cache clearing, and warns that
 * rewriting history does not undo exposure.
 */

import { maskSecrets } from "./secret-masker.js";

const SECRET_FINDING_PATTERN =
  /(secret|credential|private[-_ ]?key|api[-_ ]?key|seed[-_ ]?phrase|wallet[-_ ]?key|bip39|wif|aws-access-key|github-token|stripe|password|console-secret-logging)/i;

export function sanitizeCliHistoryPath(fileLocation: string | null | undefined): string {
  const raw = (fileLocation ?? "").trim();
  if (!raw) return ".env";

  const withoutLines = raw.replace(/:(\d+)(?:-(\d+))?$/, "").trim();
  const normalizedSlashes = withoutLines.replace(/\\/g, "/").replace(/^\.?\//, "");
  const masked = maskSecrets(normalizedSlashes)
    .replace(/[\r\n\0`]/g, "")
    .trim();

  return masked.length > 0 ? masked : ".env";
}

function shellQuoteSingle(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function baseNameOf(filePath: string): string {
  const parts = filePath.split("/").filter(Boolean);
  return parts[parts.length - 1] ?? filePath;
}

export function isSecretViolation(v: {
  ruleId?: string;
  reason?: string;
  custom?: boolean;
}): boolean {
  if (!v.custom && (!v.ruleId || v.ruleId === "console-secret-logging")) {
    return true;
  }
  const combined = `${v.ruleId ?? ""} ${v.reason ?? ""}`;
  return SECRET_FINDING_PATTERN.test(combined);
}

export function isSecretAiFinding(f: { type?: string }): boolean {
  return typeof f.type === "string" && SECRET_FINDING_PATTERN.test(f.type);
}

export function collectSecretFilePaths(
  results: ReadonlyArray<{
    path: string;
    violations: ReadonlyArray<{ ruleId?: string; reason?: string; custom?: boolean }>;
  }>,
  aiFindings: ReadonlyArray<{ type?: string; fileLocation?: string }> = [],
): string[] {
  const unique = new Set<string>();
  for (const r of results) {
    if (r.violations.some((v) => isSecretViolation(v))) {
      unique.add(sanitizeCliHistoryPath(r.path));
    }
  }
  for (const f of aiFindings) {
    if (isSecretAiFinding(f) && f.fileLocation) {
      unique.add(sanitizeCliHistoryPath(f.fileLocation));
    }
  }
  return [...unique];
}

export function formatCliHistoryRewriteGuidance(fileLocations: readonly string[]): string {
  const uniquePaths = [
    ...new Set(fileLocations.map((p) => sanitizeCliHistoryPath(p)).filter(Boolean)),
  ];
  const targets = uniquePaths.length > 0 ? uniquePaths : [".env"];
  const shownTargets = targets.slice(0, 10);

  const filterRepoCommands = shownTargets.map(
    (p) => `     git filter-repo --invert-paths --path ${shellQuoteSingle(p)} --force`,
  );
  const bfgCommands = [
    ...new Set(
      shownTargets.map(
        (p) => `     bfg --delete-files ${shellQuoteSingle(baseNameOf(p))} repo.git`,
      ),
    ),
  ];

  const lines: string[] = [
    "",
    "🧹 Secret Git History Rewrite Guidance (Rotate First):",
    "   ⚠️  Warning: Rewriting git history does NOT undo exposure if commits were already pushed, forked, mirrored, or logged.",
    "   1. Rotate and revoke the exposed secret(s) FIRST at the provider before rewriting history.",
    "   2. Rewrite git history with git filter-repo or BFG Repo-Cleaner:",
    ...filterRepoCommands,
    ...bfgCommands,
    "     # Or scrub only the leaked string via an untracked local replacements.txt file:",
    "     git filter-repo --replace-text replacements.txt --force",
    "     bfg --replace-text replacements.txt repo.git",
    "     # Expire reflogs and repack before force-pushing:",
    "     git reflog expire --expire=now --all && git gc --prune=now --aggressive",
    "   3. Force-push and coordinate with collaborators:",
    "     git push --force-with-lease --all && git push --force-with-lease --tags",
    "     Ask teammates to re-clone or reset hard (git fetch origin && git reset --hard origin/<branch>) so stale commits are not pushed back.",
    "   4. Clear CI/CD, artifact, PR commit, and mirror caches, then re-run `secureflow history` to verify.",
  ];

  if (targets.length > shownTargets.length) {
    lines.push(`   (...and ${targets.length - shownTargets.length} more leaked file path(s))`);
  }

  return lines.join("\n");
}
