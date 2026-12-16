import { describe, it, expect, beforeAll, afterEach } from "vitest";
import { execFileSync, execSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { pathToFileURL } from "node:url";

const CLI_DIR = path.resolve(__dirname, "..");
const BIN_PATH = path.resolve(CLI_DIR, "dist/index.js");

interface RunResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCli(
  args: string[],
  cwd: string,
  env: Record<string, string | undefined> = {},
): RunResult {
  const result = spawnSync("node", [BIN_PATH, ...args], {
    cwd,
    encoding: "utf-8",
    env: {
      ...process.env,
      NO_COLOR: "1",
      CI: "true",
      LOCAL_AI_URL: "http://127.0.0.1:0", // Prevent external calls
      ...env,
    },
    timeout: 30000,
  });

  return {
    status: result.status,
    stdout: result.stdout || "",
    stderr: result.stderr || "",
  };
}

function runGit(args: string[], cwd: string): string {
  return execSync(`git -c core.hooksPath="" ${args.join(" ")}`, {
    cwd,
    encoding: "utf-8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function initGitRepo(repoDir: string): void {
  fs.mkdirSync(repoDir, { recursive: true });
  runGit(["init", "-b", "main"], repoDir);
  runGit(["config", "user.name", '"Test Runner"'], repoDir);
  runGit(["config", "user.email", '"test@secureflow.local"'], repoDir);
  runGit(["config", "commit.gpgsign", "false"], repoDir);
}

describe("--since REF CLI Integration Tests", () => {
  let tempBaseDir: string;

  beforeAll(() => {
    // Ensure CLI binary is compiled
    if (!fs.existsSync(BIN_PATH)) {
      execSync("npm run build", { cwd: CLI_DIR, stdio: "ignore" });
    }
  }, 60000);

  afterEach(() => {
    if (tempBaseDir && fs.existsSync(tempBaseDir)) {
      try {
        fs.rmSync(tempBaseDir, { recursive: true, force: true });
      } catch {
        // Ignored on Windows file locks
      }
    }
  });

  it("scans only added, modified, and renamed files compared to ref, skipping deleted and untouched files", () => {
    tempBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-since-test-"));
    initGitRepo(tempBaseDir);

    // Initial commit on main
    fs.writeFileSync(path.join(tempBaseDir, "untouched.ts"), "export const a = 1;\n");
    fs.writeFileSync(path.join(tempBaseDir, "to-modify.ts"), "export const b = 2;\n");
    fs.writeFileSync(path.join(tempBaseDir, "to-delete.ts"), "export const c = 3;\n");
    fs.writeFileSync(path.join(tempBaseDir, "to-rename.ts"), "export const d = 4;\n");

    runGit(["add", "."], tempBaseDir);
    runGit(["commit", "--no-verify", "-m", '"initial commit"'], tempBaseDir);

    // Create and switch to feature branch
    runGit(["checkout", "-b", "feature-branch"], tempBaseDir);

    // 1. Add new clean file
    fs.writeFileSync(path.join(tempBaseDir, "added.ts"), "export const added = 5;\n");

    // 2. Modify existing file
    fs.writeFileSync(path.join(tempBaseDir, "to-modify.ts"), "export const b = 200;\n");

    // 3. Delete file
    runGit(["rm", "to-delete.ts"], tempBaseDir);

    // 4. Rename file
    runGit(["mv", "to-rename.ts", "renamed.ts"], tempBaseDir);

    // Commit changes to feature branch
    runGit(["add", "."], tempBaseDir);
    runGit(["commit", "--no-verify", "-m", '"feature branch changes"'], tempBaseDir);

    // Run CLI with --since main in json format to inspect files
    const res = runCli(["--since", "main", "--format", "json"], tempBaseDir);

    expect(res.status).toBe(0);
    const jsonOutput = JSON.parse(res.stdout);
    const scannedPaths = jsonOutput.map((r: { path: string }) => r.path).sort();

    // Only added, modified, and renamed files should appear
    expect(scannedPaths).toEqual(["added.ts", "renamed.ts", "to-modify.ts"]);
    // Deleted file and untouched file should NOT be in the results
    expect(scannedPaths).not.toContain("to-delete.ts");
    expect(scannedPaths).not.toContain("untouched.ts");
  }, 20000);

  it("detects violations in changed files and shows correct count in text output", () => {
    tempBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-since-test-"));
    initGitRepo(tempBaseDir);

    fs.writeFileSync(path.join(tempBaseDir, "clean.ts"), "export const x = 1;\n");
    runGit(["add", "."], tempBaseDir);
    runGit(["commit", "--no-verify", "-m", '"initial commit"'], tempBaseDir);

    runGit(["checkout", "-b", "feat-leak"], tempBaseDir);

    // Add a file with secret logging violation and commit it
    fs.writeFileSync(
      path.join(tempBaseDir, "leak.ts"),
      'console.log("Secret key:", process.env.AWS_SECRET_ACCESS_KEY);\n',
    );
    runGit(["add", "."], tempBaseDir);
    runGit(["commit", "--no-verify", "-m", '"add secret leak"'], tempBaseDir);

    const res = runCli(["--since", "main"], tempBaseDir);

    expect(res.status).toBe(1);
    expect(res.stdout + res.stderr).toContain("leak.ts");
    expect(res.stdout + res.stderr).toContain("SecureFlow blocked this commit");
  });

  it("passes with correct mode summary when all changed files are clean", () => {
    tempBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-since-test-"));
    initGitRepo(tempBaseDir);

    fs.writeFileSync(path.join(tempBaseDir, "clean.ts"), "export const x = 1;\n");
    runGit(["add", "."], tempBaseDir);
    runGit(["commit", "--no-verify", "-m", '"initial"'], tempBaseDir);

    // Modify clean.ts in working tree
    fs.writeFileSync(path.join(tempBaseDir, "clean.ts"), "export const x = 2;\n");

    const res = runCli(["--since", "HEAD"], tempBaseDir);

    expect(res.status).toBe(0);
    expect(res.stdout).toContain("✅ SecureFlow scan passed (1 changed file(s) since HEAD).");
  });

  it("fails with a clear error when git reference does not exist", () => {
    tempBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-since-test-"));
    initGitRepo(tempBaseDir);

    fs.writeFileSync(path.join(tempBaseDir, "clean.ts"), "export const x = 1;\n");
    runGit(["add", "."], tempBaseDir);
    runGit(["commit", "--no-verify", "-m", '"initial"'], tempBaseDir);

    const res = runCli(["--since", "non-existent-ref-xyz"], tempBaseDir);

    expect(res.status).toBe(1);
    expect(res.stderr).toContain(
      '❌ [SecureFlow] Git reference "non-existent-ref-xyz" does not exist.',
    );
  });

  it("scans tracked edits from detached HEAD without scanning untracked files", () => {
    tempBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-since-detached-"));
    initGitRepo(tempBaseDir);
    const tracked = path.join(tempBaseDir, "tracked.ts");
    fs.writeFileSync(tracked, "export const count = 1;\n");
    runGit(["add", "tracked.ts"], tempBaseDir);
    runGit(["commit", "-m", "baseline"], tempBaseDir);
    runGit(["checkout", "--detach", "HEAD"], tempBaseDir);

    fs.writeFileSync(tracked, "export const count = 2;\n");
    fs.writeFileSync(path.join(tempBaseDir, "untracked.ts"), "export const unused = true;\n");
    const res = runCli(["--since", "HEAD", "--format", "json", "--no-cache"], tempBaseDir);

    expect(res.status, res.stderr).toBe(0);
    expect(JSON.parse(res.stdout).map((file: { path: string }) => file.path)).toEqual([
      "tracked.ts",
    ]);
  });

  it("reports a shallow clone's missing ref and scans against its available tip", () => {
    tempBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-since-shallow-"));
    const source = path.join(tempBaseDir, "source");
    const clone = path.join(tempBaseDir, "shallow clone");
    initGitRepo(source);
    const file = path.join(source, "app.ts");
    fs.writeFileSync(file, "export const score = 1;\n");
    runGit(["add", "app.ts"], source);
    runGit(["commit", "-m", "baseline"], source);
    const oldTip = runGit(["rev-parse", "HEAD"], source).trim();
    fs.writeFileSync(file, "export const score = 2;\n");
    runGit(["commit", "-am", "update"], source);
    execFileSync("git", ["clone", "--depth=1", pathToFileURL(source).href, clone], {
      stdio: "pipe",
    });
    expect(runGit(["rev-parse", "--is-shallow-repository"], clone).trim()).toBe("true");

    const missing = runCli(["--since", oldTip, "--no-cache"], clone);
    expect(missing.status).toBe(1);
    expect(missing.stderr).toContain(`Git reference "${oldTip}" does not exist.`);

    fs.writeFileSync(path.join(clone, "app.ts"), "export const score = 3;\n");
    const available = runCli(["--since", "HEAD", "--format", "json", "--no-cache"], clone);
    expect(available.status, available.stderr).toBe(0);
    expect(JSON.parse(available.stdout).map((entry: { path: string }) => entry.path)).toEqual([
      "app.ts",
    ]);
  });

  it("resolves monorepo diff paths from the repository root when invoked in a nested package", () => {
    tempBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-since-monorepo-"));
    initGitRepo(tempBaseDir);
    const packages = path.join(tempBaseDir, "packages");
    const client = path.join(packages, "client");
    const server = path.join(packages, "server");
    for (const dir of [client, server]) {
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, "index.ts"), "export const version = 1;\n");
    }
    fs.writeFileSync(
      path.join(tempBaseDir, "package.json"),
      JSON.stringify({ private: true, workspaces: ["packages/*"] }),
    );
    runGit(["add", "."], tempBaseDir);
    runGit(["commit", "-m", "baseline"], tempBaseDir);
    for (const dir of [client, server]) {
      fs.writeFileSync(path.join(dir, "index.ts"), "export const version = 2;\n");
    }

    const res = runCli(["--since", "HEAD", "--format", "json", "--no-cache"], client);

    expect(res.status, res.stderr).toBe(0);
    const paths = (JSON.parse(res.stdout) as Array<{ path: string }>).map((file) => file.path);
    expect(paths.sort()).toEqual(["packages/client/index.ts", "packages/server/index.ts"]);
  });

  it("fails with a clear error when directory is not a git repository", () => {
    tempBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-since-test-"));
    // Note: Do NOT initialize git repository here

    const res = runCli(["--since", "main"], tempBaseDir);

    expect(res.status).toBe(1);
    expect(res.stderr).toContain("❌ [SecureFlow] Not a git repository (or git is not on PATH).");
  });

  it("fails with a clear error when --since is missing an argument", () => {
    tempBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-since-test-"));
    initGitRepo(tempBaseDir);

    const res = runCli(["--since"], tempBaseDir);

    expect(res.status).toBe(1);
    expect(res.stderr).toContain(
      "❌ [SecureFlow] --since requires a git reference (e.g. --since origin/main)",
    );
  });

  it("diffs against the merge base rather than ref tip when main has diverged (#2732)", () => {
    tempBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-since-mergebase-"));
    initGitRepo(tempBaseDir);

    // Base commit shared by main and feature-branch
    fs.writeFileSync(path.join(tempBaseDir, "shared.ts"), "export const v = 1;\n");
    fs.writeFileSync(
      path.join(tempBaseDir, "legacy.ts"),
      'console.log("legacy", process.env.LEGACY_SECRET);\nexport const safe = 1;\n',
    );
    runGit(["add", "."], tempBaseDir);
    runGit(["commit", "--no-verify", "-m", '"base commit"'], tempBaseDir);

    // Create feature branch BEFORE main moves forward
    runGit(["checkout", "-b", "feature-long-lived"], tempBaseDir);
    fs.writeFileSync(path.join(tempBaseDir, "feature.ts"), "export const feat = true;\n");
    // Modify only line 2 of legacy.ts cleanly without introducing any new secret on changed lines
    fs.writeFileSync(
      path.join(tempBaseDir, "legacy.ts"),
      'console.log("legacy", process.env.LEGACY_SECRET);\nexport const safe = 2;\n',
    );
    runGit(["add", "."], tempBaseDir);
    runGit(["commit", "--no-verify", "-m", '"feature work"'], tempBaseDir);

    // Advance main with a new commit that only main has
    runGit(["checkout", "main"], tempBaseDir);
    fs.writeFileSync(
      path.join(tempBaseDir, "main-only.ts"),
      'console.log("main leak", process.env.MAIN_ONLY_SECRET);\n',
    );
    runGit(["add", "."], tempBaseDir);
    runGit(["commit", "--no-verify", "-m", '"main advances"'], tempBaseDir);

    // Return to feature branch and scan --since main
    runGit(["checkout", "feature-long-lived"], tempBaseDir);
    const res = runCli(["--since", "main", "--format", "json", "--no-cache"], tempBaseDir);

    expect(res.status, res.stderr).toBe(0);
    const parsed = JSON.parse(res.stdout) as Array<{ path: string; violations: unknown[] }>;
    const scannedPaths = parsed.map((entry) => entry.path).sort();

    // Must scan only files changed on feature-branch since merge-base, NOT main-only.ts from main tip
    expect(scannedPaths).toEqual(["feature.ts", "legacy.ts"]);
    expect(scannedPaths).not.toContain("main-only.ts");

    // Pre-existing violation on unchanged line 1 of legacy.ts must NOT fail the branch diff scan
    const legacyEntry = parsed.find((entry) => entry.path === "legacy.ts");
    expect(legacyEntry?.violations).toEqual([]);
  });

  it("reports helpful error in a shallow clone when merge-base history is missing (#2732)", () => {
    tempBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-since-shallow-mergebase-"));
    const source = path.join(tempBaseDir, "source");
    const clone = path.join(tempBaseDir, "clone");
    initGitRepo(source);

    fs.writeFileSync(path.join(source, "base.ts"), "export const a = 1;\n");
    runGit(["add", "."], source);
    runGit(["commit", "--no-verify", "-m", '"base"'], source);

    runGit(["checkout", "-b", "feature"], source);
    fs.writeFileSync(path.join(source, "feat.ts"), "export const f = 1;\n");
    runGit(["add", "."], source);
    runGit(["commit", "--no-verify", "-m", '"feat1"'], source);
    fs.writeFileSync(path.join(source, "feat.ts"), "export const f = 2;\n");
    runGit(["add", "."], source);
    runGit(["commit", "--no-verify", "-m", '"feat2"'], source);

    runGit(["checkout", "main"], source);
    fs.writeFileSync(path.join(source, "main.ts"), "export const m = 1;\n");
    runGit(["add", "."], source);
    runGit(["commit", "--no-verify", "-m", '"main1"'], source);

    // Depth-1 clone with both branches fetched at depth=1 drops their common ancestor
    execFileSync(
      "git",
      ["clone", "--depth=1", "--no-single-branch", pathToFileURL(source).href, clone],
      { stdio: "pipe" },
    );
    runGit(["checkout", "feature"], clone);
    expect(runGit(["rev-parse", "--is-shallow-repository"], clone).trim()).toBe("true");

    const res = runCli(["--since", "origin/main", "--no-cache"], clone);
    expect(res.status).toBe(1);
    expect(res.stderr).toMatch(/shallow clone/i);
    expect(res.stderr).toMatch(/fetch --unshallow|fetch/i);
  });
});
