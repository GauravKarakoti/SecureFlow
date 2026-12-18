import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export type ChangeLevel = "breaking" | "minor" | "patch" | "dependencies";

export interface ChangesetEntry {
  packageName: string;
  level: ChangeLevel;
  summary: string;
  source: "changeset" | "changelog";
  commitHash?: string;
}

export interface ParsedReleaseTag {
  tag: string;
  packageName: string;
  version: string;
  isPrerelease: boolean;
}

export interface GenerateReleaseNotesOptions {
  tag: string;
  repoRoot?: string;
  repository?: string;
  changesetDir?: string;
  includePendingChangesets?: boolean;
  previousTag?: string | null;
}

export interface PublishReleaseOptions {
  tag: string;
  title?: string;
  notes: string;
  repository: string;
  prerelease?: boolean;
  dryRun?: boolean;
}

export interface CommandRunnerResult {
  status: number;
  stdout: string;
  stderr: string;
}

export type CommandRunner = (
  command: string,
  args: string[],
  options?: { cwd?: string; env?: NodeJS.ProcessEnv },
) => CommandRunnerResult;

const DEFAULT_REPO_SLUG = "GauravKarakoti/SecureFlow";
const SEMVER_PRERELEASE_RE = /-[0-9A-Za-z.-]+(?:\+[0-9A-Za-z.-]+)?$/;

const PACKAGE_ALIASES: Record<string, string[]> = {
  "secureflow-cli": ["secureflow-cli", "@secureflow/cli"],
  "@secureflow/cli": ["secureflow-cli", "@secureflow/cli"],
  secureflow: ["secureflow"],
  "@secureflow/api-client": ["@secureflow/api-client"],
};

const PACKAGE_CHANGELOG_PATHS: Record<string, string> = {
  "secureflow-cli": "packages/cli/CHANGELOG.md",
  "@secureflow/cli": "packages/cli/CHANGELOG.md",
  "@secureflow/api-client": "packages/api-client/CHANGELOG.md",
  secureflow: "CHANGELOG.md",
};

/**
 * Parses a git tag into package name, version, and prerelease indicator.
 */
export function parseReleaseTag(rawTag: string): ParsedReleaseTag {
  const tag = rawTag.trim();
  if (!tag) {
    throw new Error("Release tag must not be empty.");
  }

  // Matches scoped tags like "@secureflow/api-client@1.3.0" or unscoped "secureflow-cli@3.27.0"
  const atIndex = tag.lastIndexOf("@");
  if (atIndex > 0) {
    const packageName = tag.slice(0, atIndex);
    const version = tag.slice(atIndex + 1).replace(/^v/, "");
    return {
      tag,
      packageName,
      version,
      isPrerelease: SEMVER_PRERELEASE_RE.test(version),
    };
  }

  // Matches CLI prefix tags like "cli-v3.27.0" or "cli-3.27.0"
  const cliPrefixMatch = tag.match(/^cli-v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)$/);
  if (cliPrefixMatch) {
    const version = cliPrefixMatch[1];
    return {
      tag,
      packageName: "secureflow-cli",
      version,
      isPrerelease: SEMVER_PRERELEASE_RE.test(version),
    };
  }

  // Matches root product tags like "v0.1.0" or "0.1.0"
  const version = tag.replace(/^v/, "");
  return {
    tag,
    packageName: "secureflow",
    version,
    isPrerelease: SEMVER_PRERELEASE_RE.test(version),
  };
}

/**
 * Maps an individual changelog/changeset summary to "breaking" when explicit
 * breaking markers are present, otherwise keeps its base bump level.
 */
export function resolveEffectiveLevel(baseLevel: ChangeLevel, summary: string): ChangeLevel {
  if (baseLevel === "breaking") {
    return "breaking";
  }
  if (/^\s*(?:BREAKING(?:\s+CHANGES?)?:|feat![(:]|fix![(:]|refactor![(:])/i.test(summary)) {
    return "breaking";
  }
  if (/\bBREAKING\s+CHANGES?\b/i.test(summary)) {
    return "breaking";
  }
  return baseLevel;
}

/**
 * Maps Changesets YAML bump types (`major`, `minor`, `patch`) to release sections.
 */
function bumpToChangeLevel(bump: string): ChangeLevel {
  const normalized = bump.trim().toLowerCase();
  if (normalized === "major") {
    return "breaking";
  }
  if (normalized === "minor") {
    return "minor";
  }
  return "patch";
}

/**
 * Parses a Changesets markdown file (`.changeset/<name>.md`) into structured entries.
 */
export function parseChangesetMarkdown(content: string): ChangesetEntry[] {
  const match = content.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n*([\s\S]*)$/);
  if (!match) {
    return [];
  }

  const frontmatter = match[1];
  const rawBody = match[2].trim();
  if (!rawBody) {
    return [];
  }

  const collapsedSummary = rawBody
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .join(" ");

  const entries: ChangesetEntry[] = [];
  for (const line of frontmatter.split(/\r?\n/)) {
    const pkgMatch = line.match(/^\s*["']?([^"':]+)["']?\s*:\s*(major|minor|patch)\s*$/i);
    if (!pkgMatch) {
      continue;
    }
    const packageName = pkgMatch[1].trim();
    const baseLevel = bumpToChangeLevel(pkgMatch[2]);
    entries.push({
      packageName,
      level: resolveEffectiveLevel(baseLevel, collapsedSummary),
      summary: collapsedSummary,
      source: "changeset",
    });
  }

  return entries;
}

function matchesPackage(candidate: string, targetPackage: string): boolean {
  const aliases = PACKAGE_ALIASES[targetPackage] ?? [targetPackage];
  return aliases.includes(candidate);
}

/**
 * Extracts structured entries for a given version heading from a Changesets
 * or Keep-a-Changelog formatted `CHANGELOG.md`.
 */
export function parseChangelogVersionSection(
  markdown: string,
  version: string,
  packageName: string,
): ChangesetEntry[] {
  const lines = markdown.split(/\r?\n/);
  const escapedVersion = version.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const versionHeadingRe = new RegExp(`^##\\s+\\[?v?${escapedVersion}\\]?(?:\\s|$|\\s*-\\s*)`);

  let inTargetSection = false;
  let currentHeadingLevel: ChangeLevel = "patch";
  const entries: ChangesetEntry[] = [];
  let activeBullet: { level: ChangeLevel; parts: string[]; commitHash?: string } | null = null;

  const flushBullet = () => {
    if (!activeBullet) {
      return;
    }
    const text = activeBullet.parts.join(" ").trim();
    if (text) {
      const level = resolveEffectiveLevel(activeBullet.level, text);
      entries.push({
        packageName,
        level,
        summary: text,
        source: "changelog",
        commitHash: activeBullet.commitHash,
      });
    }
    activeBullet = null;
  };

  for (const line of lines) {
    if (/^##\s+/.test(line)) {
      if (inTargetSection) {
        flushBullet();
        break;
      }
      if (versionHeadingRe.test(line)) {
        inTargetSection = true;
      }
      continue;
    }

    if (!inTargetSection) {
      continue;
    }

    const subHeadingMatch = line.match(/^###\s+(.+)$/);
    if (subHeadingMatch) {
      flushBullet();
      const heading = subHeadingMatch[1].trim().toLowerCase();
      if (heading.includes("major") || heading.includes("breaking")) {
        currentHeadingLevel = "breaking";
      } else if (
        heading.includes("minor") ||
        heading.includes("added") ||
        heading.includes("feat")
      ) {
        currentHeadingLevel = "minor";
      } else if (heading.includes("updated dependencies") || heading.includes("dependencies")) {
        currentHeadingLevel = "dependencies";
      } else {
        currentHeadingLevel = "patch";
      }
      continue;
    }

    const bulletMatch = line.match(/^\s*[-*]\s+(.*)$/);
    if (bulletMatch) {
      flushBullet();
      let bulletText = bulletMatch[1].trim();
      let commitHash: string | undefined;
      const hashMatch = bulletText.match(/^([0-9a-f]{7,40}):\s+(.*)$/i);
      if (hashMatch) {
        commitHash = hashMatch[1];
        bulletText = hashMatch[2].trim();
      }

      if (/^Updated dependencies/i.test(bulletText)) {
        activeBullet = { level: "dependencies", parts: [bulletText], commitHash };
      } else {
        activeBullet = { level: currentHeadingLevel, parts: [bulletText], commitHash };
      }
      continue;
    }

    if (activeBullet && /^\s+\S/.test(line)) {
      activeBullet.parts.push(line.trim());
    }
  }

  flushBullet();
  return entries;
}

function tryRunGit(args: string[], cwd: string): string | null {
  try {
    return execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return null;
  }
}

/**
 * Finds deleted `.changeset/*.md` files introduced for the target release tag commit
 * (or diff range `<previousTag>..<tag>`), recovering raw changeset metadata when available.
 */
function collectChangesetsFromGitHistory(
  repoRoot: string,
  tag: string,
  previousTag: string | null,
  targetPackage: string,
): ChangesetEntry[] {
  const tagExists = tryRunGit(["rev-parse", "--verify", tag], repoRoot);
  if (!tagExists) {
    return [];
  }

  const diffRange = previousTag ? `${previousTag}..${tag}` : `${tag}~1..${tag}`;
  const deletedFilesRaw = tryRunGit(
    ["diff", "--name-only", "--diff-filter=D", diffRange, "--", ".changeset/*.md"],
    repoRoot,
  );
  if (!deletedFilesRaw) {
    return [];
  }

  const baseRev = previousTag ?? `${tag}~1`;
  const collected: ChangesetEntry[] = [];
  for (const relPath of deletedFilesRaw.split(/\r?\n/).filter(Boolean)) {
    if (path.basename(relPath).toLowerCase() === "readme.md") {
      continue;
    }
    const content = tryRunGit(["show", `${baseRev}:${relPath}`], repoRoot);
    if (!content) {
      continue;
    }
    for (const entry of parseChangesetMarkdown(content)) {
      if (matchesPackage(entry.packageName, targetPackage) || targetPackage === "secureflow") {
        collected.push(entry);
      }
    }
  }

  return collected;
}

function collectPendingChangesetFiles(
  changesetDir: string,
  targetPackage: string,
): ChangesetEntry[] {
  if (!fs.existsSync(changesetDir)) {
    return [];
  }
  const collected: ChangesetEntry[] = [];
  for (const fileName of fs.readdirSync(changesetDir).sort()) {
    if (!fileName.endsWith(".md") || fileName.toLowerCase() === "readme.md") {
      continue;
    }
    const content = fs.readFileSync(path.join(changesetDir, fileName), "utf8");
    for (const entry of parseChangesetMarkdown(content)) {
      if (matchesPackage(entry.packageName, targetPackage) || targetPackage === "secureflow") {
        collected.push(entry);
      }
    }
  }
  return collected;
}

function resolveChangelogCandidates(repoRoot: string, packageName: string): string[] {
  const candidates: string[] = [];
  const mapped = PACKAGE_CHANGELOG_PATHS[packageName];
  if (mapped) {
    candidates.push(path.join(repoRoot, mapped));
  }

  if (packageName.startsWith("@secureflow/")) {
    const shortName = packageName.replace("@secureflow/", "");
    candidates.push(path.join(repoRoot, "packages", shortName, "CHANGELOG.md"));
  }

  candidates.push(path.join(repoRoot, "packages", "cli", "CHANGELOG.md"));
  candidates.push(path.join(repoRoot, "CHANGELOG.md"));
  return [...new Set(candidates)];
}

/**
 * Finds the immediate predecessor git tag matching the same package prefix when present.
 */
export function findPreviousReleaseTag(
  repoRoot: string,
  tag: string,
  packageName: string,
): string | null {
  const allTagsRaw = tryRunGit(["tag", "--sort=-creatordate"], repoRoot);
  if (!allTagsRaw) {
    return null;
  }
  const tags = allTagsRaw.split(/\r?\n/).filter(Boolean);
  const targetIndex = tags.indexOf(tag);
  const searchList = targetIndex >= 0 ? tags.slice(targetIndex + 1) : tags;

  for (const candidate of searchList) {
    if (candidate === tag) {
      continue;
    }
    try {
      const parsed = parseReleaseTag(candidate);
      if (matchesPackage(parsed.packageName, packageName)) {
        return candidate;
      }
    } catch {
      continue;
    }
  }
  return null;
}

function normalizeDedupKey(summary: string): string {
  return summary
    .toLowerCase()
    .replace(/\(#\d+\)/g, "")
    .replace(/\[#\d+\]\([^)]+\)/g, "")
    .replace(/`+/g, "")
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

/**
 * Deduplicates collected entries while preserving priority (`breaking` > `minor` > `patch` > `dependencies`)
 * and commit references when available from `CHANGELOG.md`.
 */
export function deduplicateEntries(entries: ChangesetEntry[]): ChangesetEntry[] {
  const byKey = new Map<string, ChangesetEntry>();
  const rank: Record<ChangeLevel, number> = {
    breaking: 4,
    minor: 3,
    patch: 2,
    dependencies: 1,
  };

  for (const entry of entries) {
    const key = normalizeDedupKey(entry.summary);
    if (!key) {
      continue;
    }
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, entry);
      continue;
    }
    const winningLevel = rank[entry.level] > rank[existing.level] ? entry.level : existing.level;
    const winningCommit = existing.commitHash ?? entry.commitHash;
    const winningSummary =
      entry.source === "changeset" && entry.summary.length >= existing.summary.length
        ? entry.summary
        : existing.summary;
    byKey.set(key, {
      ...existing,
      level: winningLevel,
      commitHash: winningCommit,
      summary: winningSummary,
    });
  }

  return [...byKey.values()];
}

function formatBullet(entry: ChangesetEntry): string {
  const prefix = entry.commitHash ? `\`${entry.commitHash}\` ` : "";
  return `- ${prefix}${entry.summary}`;
}

/**
 * Formats structured changeset entries into deterministic Markdown release notes,
 * ALWAYS placing Breaking Changes first.
 */
export function formatReleaseNotes(params: {
  parsedTag: ParsedReleaseTag;
  entries: ChangesetEntry[];
  repository?: string;
  previousTag?: string | null;
}): string {
  const { parsedTag, entries, repository = DEFAULT_REPO_SLUG, previousTag } = params;
  const deduped = deduplicateEntries(entries);

  const breaking = deduped.filter((entry) => entry.level === "breaking");
  const minor = deduped.filter((entry) => entry.level === "minor");
  const patch = deduped.filter((entry) => entry.level === "patch");
  const deps = deduped.filter((entry) => entry.level === "dependencies");

  const lines: string[] = [`## ${parsedTag.packageName} \`${parsedTag.version}\``, ""];

  // Acceptance Criterion 2: Breaking changes MUST be listed first.
  if (breaking.length > 0) {
    lines.push("### ⚠️ Breaking Changes", "");
    for (const entry of breaking) {
      lines.push(formatBullet(entry));
    }
    lines.push("");
  }

  if (minor.length > 0) {
    lines.push("### ✨ Features & Minor Changes", "");
    for (const entry of minor) {
      lines.push(formatBullet(entry));
    }
    lines.push("");
  }

  if (patch.length > 0) {
    lines.push("### 🐛 Bug Fixes & Patch Changes", "");
    for (const entry of patch) {
      lines.push(formatBullet(entry));
    }
    lines.push("");
  }

  if (deps.length > 0) {
    lines.push("### 📦 Dependency Updates", "");
    for (const entry of deps) {
      lines.push(formatBullet(entry));
    }
    lines.push("");
  }

  if (deduped.length === 0) {
    lines.push("_No changeset entries were found for this release tag._", "");
  }

  lines.push("---", "");
  if (previousTag) {
    lines.push(
      `**Full Changelog**: https://github.com/${repository}/compare/${encodeURIComponent(previousTag)}...${encodeURIComponent(parsedTag.tag)}`,
    );
  } else {
    lines.push(
      `**Release Tag**: \`${parsedTag.tag}\` on https://github.com/${repository}/releases/tag/${encodeURIComponent(parsedTag.tag)}`,
    );
  }

  return `${lines.join("\n").trimEnd()}\n`;
}

/**
 * Generates release notes for a given release tag from Changesets history and `CHANGELOG.md`.
 */
export function generateReleaseNotes(options: GenerateReleaseNotesOptions): {
  parsedTag: ParsedReleaseTag;
  entries: ChangesetEntry[];
  previousTag: string | null;
  markdown: string;
} {
  const repoRoot = options.repoRoot ?? process.cwd();
  const parsedTag = parseReleaseTag(options.tag);
  const previousTag =
    options.previousTag !== undefined
      ? options.previousTag
      : findPreviousReleaseTag(repoRoot, parsedTag.tag, parsedTag.packageName);

  const collected: ChangesetEntry[] = [];

  if (options.includePendingChangesets) {
    const changesetDir = options.changesetDir ?? path.join(repoRoot, ".changeset");
    collected.push(...collectPendingChangesetFiles(changesetDir, parsedTag.packageName));
  }

  // Extract from deleted .changeset/*.md in git release commit / tag range
  collected.push(
    ...collectChangesetsFromGitHistory(repoRoot, parsedTag.tag, previousTag, parsedTag.packageName),
  );

  // Extract matching version section from Changesets CHANGELOG.md files
  for (const changelogPath of resolveChangelogCandidates(repoRoot, parsedTag.packageName)) {
    if (!fs.existsSync(changelogPath)) {
      continue;
    }
    const content = fs.readFileSync(changelogPath, "utf8");
    const sectionEntries = parseChangelogVersionSection(
      content,
      parsedTag.version,
      parsedTag.packageName,
    );
    if (sectionEntries.length > 0) {
      collected.push(...sectionEntries);
      break;
    }
  }

  const deduped = deduplicateEntries(collected);
  const markdown = formatReleaseNotes({
    parsedTag,
    entries: deduped,
    repository: options.repository,
    previousTag,
  });

  return {
    parsedTag,
    entries: deduped,
    previousTag,
    markdown,
  };
}

function defaultCommandRunner(
  command: string,
  args: string[],
  options?: { cwd?: string; env?: NodeJS.ProcessEnv },
): CommandRunnerResult {
  const result = spawnSync(command, args, {
    cwd: options?.cwd,
    env: options?.env ?? process.env,
    encoding: "utf8",
  });
  return {
    status: result.status ?? 1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

/**
 * Idempotently creates or updates a GitHub Release for the given tag via `gh release`.
 * Safe to re-run multiple times for the same tag without failing on "already exists".
 */
export function publishGitHubRelease(
  options: PublishReleaseOptions,
  runner: CommandRunner = defaultCommandRunner,
): { action: "created" | "updated" | "dry-run"; tag: string; title: string } {
  const parsedTag = parseReleaseTag(options.tag);
  const releaseTitle =
    options.title ?? `${parsedTag.packageName} ${parsedTag.version} (${parsedTag.tag})`;
  const isPrerelease = options.prerelease ?? parsedTag.isPrerelease;

  if (options.dryRun) {
    return { action: "dry-run", tag: parsedTag.tag, title: releaseTitle };
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-release-notes-"));
  const notesFile = path.join(tmpDir, "release-notes.md");
  fs.writeFileSync(notesFile, options.notes, "utf8");

  try {
    const viewRes = runner("gh", [
      "release",
      "view",
      parsedTag.tag,
      "--repo",
      options.repository,
      "--json",
      "tagName",
    ]);

    if (viewRes.status === 0) {
      const editArgs = [
        "release",
        "edit",
        parsedTag.tag,
        "--repo",
        options.repository,
        "--title",
        releaseTitle,
        "--notes-file",
        notesFile,
        `--prerelease=${isPrerelease ? "true" : "false"}`,
      ];
      const editRes = runner("gh", editArgs);
      if (editRes.status !== 0) {
        throw new Error(
          `Failed to update GitHub Release ${parsedTag.tag}: ${editRes.stderr || editRes.stdout}`,
        );
      }
      return { action: "updated", tag: parsedTag.tag, title: releaseTitle };
    }

    const createArgs = [
      "release",
      "create",
      parsedTag.tag,
      "--repo",
      options.repository,
      "--title",
      releaseTitle,
      "--notes-file",
      notesFile,
      "--verify-tag",
    ];
    if (isPrerelease) {
      createArgs.push("--prerelease");
    }

    const createRes = runner("gh", createArgs);
    if (createRes.status !== 0) {
      throw new Error(
        `Failed to create GitHub Release ${parsedTag.tag}: ${createRes.stderr || createRes.stdout}`,
      );
    }
    return { action: "created", tag: parsedTag.tag, title: releaseTitle };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Resolves the git tag name used by Changesets / SecureFlow from a package name and version.
 */
export function resolveTagForPackage(packageName: string, version: string): string {
  if (packageName === "secureflow") {
    return `v${version.replace(/^v/, "")}`;
  }
  return `${packageName}@${version.replace(/^v/, "")}`;
}

function parseCliArgs(argv: string[]) {
  const args: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith("--")) {
      continue;
    }
    const eqIndex = token.indexOf("=");
    if (eqIndex !== -1) {
      args[token.slice(2, eqIndex)] = token.slice(eqIndex + 1);
      continue;
    }
    const key = token.slice(2);
    const next = argv[i + 1];
    if (next && !next.startsWith("--")) {
      args[key] = next;
      i++;
    } else {
      args[key] = true;
    }
  }
  return args;
}

export function runCli(argv: string[] = process.argv.slice(2)): number {
  const flags = parseCliArgs(argv);
  const repository =
    typeof flags.repo === "string"
      ? flags.repo
      : process.env.GITHUB_REPOSITORY || DEFAULT_REPO_SLUG;
  const shouldPublish = Boolean(flags.publish);
  const dryRun = Boolean(flags["dry-run"]);
  const includePending = Boolean(flags.pending);
  const prereleaseOverride =
    typeof flags.prerelease === "string"
      ? flags.prerelease === "true"
      : flags.prerelease === true
        ? true
        : undefined;

  const targetTags: string[] = [];
  if (typeof flags["published-packages"] === "string" && flags["published-packages"].trim()) {
    const parsedPackages = JSON.parse(flags["published-packages"]) as Array<{
      name: string;
      version: string;
    }>;
    for (const pkg of parsedPackages) {
      if (pkg?.name && pkg?.version) {
        targetTags.push(resolveTagForPackage(pkg.name, pkg.version));
      }
    }
  } else if (typeof flags.tag === "string" && flags.tag.trim()) {
    targetTags.push(flags.tag.trim());
  } else {
    console.error(
      "Usage: tsx scripts/generate-release-notes.ts --tag <tag> [--output <file>] [--publish]",
    );
    return 1;
  }

  for (const tag of targetTags) {
    const generated = generateReleaseNotes({
      tag,
      repository,
      includePendingChangesets: includePending,
      previousTag: typeof flags["previous-tag"] === "string" ? flags["previous-tag"] : undefined,
    });

    if (typeof flags.output === "string" && flags.output.trim()) {
      fs.writeFileSync(flags.output, generated.markdown, "utf8");
    }

    if (shouldPublish) {
      const outcome = publishGitHubRelease({
        tag,
        notes: generated.markdown,
        repository,
        prerelease: prereleaseOverride,
        dryRun,
      });
      console.log(`Release ${outcome.action}: ${outcome.tag} (${outcome.title})`);
    } else if (typeof flags.output !== "string") {
      process.stdout.write(generated.markdown);
    }
  }

  return 0;
}

const isDirectExecution =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  process.exit(runCli());
}
