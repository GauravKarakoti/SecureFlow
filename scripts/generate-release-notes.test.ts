import { describe, it, expect, afterEach } from "vitest";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  deduplicateEntries,
  formatReleaseNotes,
  generateReleaseNotes,
  parseChangelogVersionSection,
  parseChangesetMarkdown,
  parseReleaseTag,
  publishGitHubRelease,
  resolveTagForPackage,
  type CommandRunner,
} from "./generate-release-notes";

const repoRoot = path.resolve(__dirname, "..");

describe("Changeset GitHub Release notes generator (#2911)", () => {
  const tmpDirs: string[] = [];

  function makeTmpDir(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-relnotes-"));
    tmpDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    for (const dir of tmpDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("parses package and root release tags cleanly", () => {
    expect(parseReleaseTag("secureflow-cli@3.27.0")).toEqual({
      tag: "secureflow-cli@3.27.0",
      packageName: "secureflow-cli",
      version: "3.27.0",
      isPrerelease: false,
    });

    expect(parseReleaseTag("@secureflow/api-client@1.4.0-rc.1")).toEqual({
      tag: "@secureflow/api-client@1.4.0-rc.1",
      packageName: "@secureflow/api-client",
      version: "1.4.0-rc.1",
      isPrerelease: true,
    });

    expect(parseReleaseTag("v0.2.0")).toEqual({
      tag: "v0.2.0",
      packageName: "secureflow",
      version: "0.2.0",
      isPrerelease: false,
    });

    expect(resolveTagForPackage("secureflow", "0.2.0")).toBe("v0.2.0");
    expect(resolveTagForPackage("secureflow-cli", "3.28.0")).toBe("secureflow-cli@3.28.0");
  });

  it("parses .changeset markdown frontmatter and elevates breaking change markers", () => {
    const majorEntries = parseChangesetMarkdown(`---
"secureflow-cli": major
"secureflow": minor
---

Drop Node 18 support and require TLS 1.3 for remote webhook relays.
`);
    expect(majorEntries).toHaveLength(2);
    expect(majorEntries[0]).toMatchObject({
      packageName: "secureflow-cli",
      level: "breaking",
      source: "changeset",
    });
    expect(majorEntries[1]).toMatchObject({
      packageName: "secureflow",
      level: "minor",
      source: "changeset",
    });

    const explicitBreaking = parseChangesetMarkdown(`---
"secureflow-cli": minor
---

BREAKING CHANGE: Replace legacy \`--raw\` output flag with \`--format json\`.
`);
    expect(explicitBreaking[0]?.level).toBe("breaking");
  });

  it("orders Breaking Changes strictly before Minor, Patch, and Dependency sections", () => {
    const parsedTag = parseReleaseTag("secureflow-cli@4.0.0");
    const markdown = formatReleaseNotes({
      parsedTag,
      previousTag: "secureflow-cli@3.27.0",
      repository: "GauravKarakoti/SecureFlow",
      entries: [
        {
          packageName: "secureflow-cli",
          level: "patch",
          summary: "Fix symlink path normalization in staged scan.",
          source: "changelog",
          commitHash: "111aaaa",
        },
        {
          packageName: "secureflow-cli",
          level: "dependencies",
          summary: "Updated dependencies [zod@4.7.0]",
          source: "changelog",
        },
        {
          packageName: "secureflow-cli",
          level: "minor",
          summary: "Add SARIF 2.1.0 streaming exporter.",
          source: "changeset",
        },
        {
          packageName: "secureflow-cli",
          level: "breaking",
          summary: "Remove deprecated `--legacy-config` CLI flag.",
          source: "changeset",
          commitHash: "999ffff",
        },
      ],
    });

    const breakingIdx = markdown.indexOf("### ⚠️ Breaking Changes");
    const minorIdx = markdown.indexOf("### ✨ Features & Minor Changes");
    const patchIdx = markdown.indexOf("### 🐛 Bug Fixes & Patches");
    const fallbackPatchIdx = markdown.indexOf("### 🐛 Bug Fixes & Patch Changes");
    const actualPatchIdx = patchIdx >= 0 ? patchIdx : fallbackPatchIdx;
    const depsIdx = markdown.indexOf("### 📦 Dependency Updates");

    expect(breakingIdx).toBeGreaterThan(-1);
    expect(minorIdx).toBeGreaterThan(breakingIdx);
    expect(actualPatchIdx).toBeGreaterThan(minorIdx);
    expect(depsIdx).toBeGreaterThan(actualPatchIdx);
    expect(markdown).toContain(
      "**Full Changelog**: https://github.com/GauravKarakoti/SecureFlow/compare/secureflow-cli%403.27.0...secureflow-cli%404.0.0",
    );
  });

  it("extracts version sections from repository CHANGELOG files accurately", () => {
    const cliChangelog = fs.readFileSync(
      path.join(repoRoot, "packages", "cli", "CHANGELOG.md"),
      "utf8",
    );
    const cli327 = parseChangelogVersionSection(cliChangelog, "3.27.0", "secureflow-cli");
    expect(cli327.length).toBeGreaterThan(10);
    expect(cli327.some((e) => e.level === "minor")).toBe(true);
    expect(cli327.some((e) => e.level === "patch")).toBe(true);

    const generated = generateReleaseNotes({
      tag: "secureflow-cli@3.27.0",
      repoRoot,
      previousTag: null,
    });
    expect(generated.markdown).toContain("## secureflow-cli `3.27.0`");
    expect(generated.markdown).toContain("cca3cc5");
  });

  it("recovers consumed .changeset files across git tag ranges and deduplicates against CHANGELOG", () => {
    const repo = makeTmpDir();
    const git = (args: string[]) =>
      execFileSync("git", args, { cwd: repo, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

    git(["init"]);
    git(["config", "user.email", "ci@secureflow.dev"]);
    git(["config", "user.name", "SecureFlow CI"]);

    fs.mkdirSync(path.join(repo, ".changeset"), { recursive: true });
    fs.mkdirSync(path.join(repo, "packages", "cli"), { recursive: true });
    fs.writeFileSync(
      path.join(repo, ".changeset", "breaking-api.md"),
      '---\n"secureflow-cli": major\n---\n\nRemove plaintext token cache file format (#9999).\n',
      "utf8",
    );
    fs.writeFileSync(
      path.join(repo, "packages", "cli", "CHANGELOG.md"),
      "# secureflow-cli\n\n## 3.27.0\n\n### Patch Changes\n\n- abc0001: Initial release\n",
      "utf8",
    );
    git(["add", "."]);
    git(["commit", "-m", "feat: add breaking changeset"]);
    git(["tag", "secureflow-cli@3.27.0"]);

    // Consume the changeset into CHANGELOG for 4.0.0
    fs.rmSync(path.join(repo, ".changeset", "breaking-api.md"));
    fs.writeFileSync(
      path.join(repo, "packages", "cli", "CHANGELOG.md"),
      [
        "# secureflow-cli",
        "",
        "## 4.0.0",
        "",
        "### Major Changes",
        "",
        "- deadbee: Remove plaintext token cache file format (#9999).",
        "",
        "### Minor Changes",
        "",
        "- cafe123: Add hardware keystore integration (#10000).",
        "",
      ].join("\n"),
      "utf8",
    );
    git(["add", "."]);
    git(["commit", "-m", "chore(release): 4.0.0"]);
    git(["tag", "secureflow-cli@4.0.0"]);

    const notes = generateReleaseNotes({
      tag: "secureflow-cli@4.0.0",
      repoRoot: repo,
      previousTag: "secureflow-cli@3.27.0",
    });

    // Deduplicated to 1 breaking entry + 1 minor entry, with commit hash preserved
    expect(notes.entries.filter((e) => e.level === "breaking")).toHaveLength(1);
    expect(notes.entries.filter((e) => e.level === "minor")).toHaveLength(1);
    expect(notes.markdown.indexOf("### ⚠️ Breaking Changes")).toBeLessThan(
      notes.markdown.indexOf("### ✨ Features & Minor Changes"),
    );
    expect(notes.markdown).toContain("`deadbee`");
  });

  it("publishes GitHub Releases idempotently (creates missing release, edits existing release on re-run)", () => {
    const calls: string[][] = [];
    let releaseExists = false;

    const runner: CommandRunner = (_cmd, args) => {
      calls.push(args);
      if (args[0] === "release" && args[1] === "view") {
        return releaseExists
          ? { status: 0, stdout: '{"tagName":"secureflow-cli@4.0.0"}', stderr: "" }
          : { status: 1, stdout: "", stderr: "release not found" };
      }
      if (args[0] === "release" && args[1] === "create") {
        releaseExists = true;
        return { status: 0, stdout: "https://github.com/org/repo/releases/tag/v4", stderr: "" };
      }
      if (args[0] === "release" && args[1] === "edit") {
        return { status: 0, stdout: "https://github.com/org/repo/releases/tag/v4", stderr: "" };
      }
      return { status: 1, stdout: "", stderr: "unexpected command" };
    };

    const first = publishGitHubRelease(
      {
        tag: "secureflow-cli@4.0.0",
        notes: "## secureflow-cli 4.0.0\n",
        repository: "GauravKarakoti/SecureFlow",
      },
      runner,
    );
    expect(first.action).toBe("created");

    // Re-running for the exact same tag edits rather than failing with already_exists
    const second = publishGitHubRelease(
      {
        tag: "secureflow-cli@4.0.0",
        notes: "## secureflow-cli 4.0.0 (updated)\n",
        repository: "GauravKarakoti/SecureFlow",
      },
      runner,
    );
    expect(second.action).toBe("updated");
    expect(calls.map((c) => `${c[0]} ${c[1]}`)).toEqual([
      "release view",
      "release create",
      "release view",
      "release edit",
    ]);
  });

  it("wires idempotent release notes publishing into workflows and documents the process in CONTRIBUTING.md", () => {
    const releaseWorkflow = fs.readFileSync(
      path.join(repoRoot, ".github", "workflows", "release.yml"),
      "utf8",
    );
    const ciWorkflow = fs.readFileSync(
      path.join(repoRoot, ".github", "workflows", "ci.yml"),
      "utf8",
    );
    const contributing = fs.readFileSync(path.join(repoRoot, "CONTRIBUTING.md"), "utf8");

    expect(releaseWorkflow).toContain("scripts/generate-release-notes.ts");
    expect(releaseWorkflow).toContain("--publish");
    expect(releaseWorkflow).toContain("workflow_dispatch:");
    expect(ciWorkflow).toContain("scripts/generate-release-notes.ts");
    expect(contributing).toContain("GitHub Release");
    expect(contributing).toContain("Breaking");
    expect(contributing).toContain("idempotent");
  });

  it("deduplicates matching summaries cleanly keeping highest severity level", () => {
    const deduped = deduplicateEntries([
      {
        packageName: "secureflow-cli",
        level: "minor",
        summary: "Updated CLI output contract (#123).",
        source: "changelog",
        commitHash: "1234567",
      },
      {
        packageName: "secureflow-cli",
        level: "breaking",
        summary: "Updated CLI output contract (#123).",
        source: "changeset",
      },
    ]);
    expect(deduped).toHaveLength(1);
    expect(deduped[0]).toMatchObject({
      level: "breaking",
      commitHash: "1234567",
    });
  });
});
