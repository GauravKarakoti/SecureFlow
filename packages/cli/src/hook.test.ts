import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import fs from "fs";
import path from "path";
import os from "os";
import { execFileSync } from "child_process";
import {
  installHook,
  uninstallHook,
  printHookHelp,
  HOOK_MARKER,
  HOOK_BLOCK_START,
  HOOK_BLOCK_END,
  BACKUP_SUFFIX,
} from "./hook.js";
import { getGitHooksDir, getStagedFiles, readStagedContent } from "./git.js";
import { scanFile } from "./scanner.js";

function initGitRepo(dir: string): void {
  execFileSync("git", ["init"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.name", "Test User"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.email", "test@secureflow.io"], {
    cwd: dir,
    stdio: "ignore",
  });
}

describe("Git Hook Management (#2020, #2143)", () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-hook-test-"));
  });

  afterEach(() => {
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup error
    }
  });

  it("fails gracefully when not inside a git repository", async () => {
    const res = await installHook({ cwd: tempDir });
    expect(res.success).toBe(false);
    expect(res.message).toContain("Not a git repository");

    const unRes = await uninstallHook({ cwd: tempDir });
    expect(unRes.success).toBe(false);
    expect(unRes.message).toContain("Not a git repository");
  });

  it("installs pre-commit hook in a fresh git repository with --no-verify notice", async () => {
    initGitRepo(tempDir);

    const res = await installHook({ cwd: tempDir });
    expect(res.success).toBe(true);
    expect(res.message).toContain("Successfully installed pre-commit hook");
    expect(res.message).toContain("--no-verify");

    const hooksDir = getGitHooksDir(tempDir);
    const hookPath = path.join(hooksDir, "pre-commit");

    expect(fs.existsSync(hookPath)).toBe(true);
    const content = fs.readFileSync(hookPath, "utf-8");
    expect(content).toContain(HOOK_MARKER);
    expect(content).toContain(HOOK_BLOCK_START);
    expect(content).toContain(HOOK_BLOCK_END);
    expect(content).toContain("scan --staged");
    expect(content).toContain("--no-verify");
  });

  it("reports already configured when SecureFlow hook is already installed", async () => {
    initGitRepo(tempDir);

    await installHook({ cwd: tempDir });
    const res = await installHook({ cwd: tempDir, force: false });

    expect(res.success).toBe(true);
    expect(res.message).toContain("already configured");
  });

  it("safely adds to an existing hook without overwriting it and preserves existing content on install and uninstall", async () => {
    initGitRepo(tempDir);
    const hooksDir = getGitHooksDir(tempDir);
    fs.mkdirSync(hooksDir, { recursive: true });
    const hookPath = path.join(hooksDir, "pre-commit");
    const existingHook = "#!/bin/sh\necho 'running existing linter'\n";
    fs.writeFileSync(hookPath, existingHook, "utf-8");

    // Install: appends SecureFlow block without overwriting existing content
    const res = await installHook({ cwd: tempDir });
    expect(res.success).toBe(true);
    expect(res.message).toContain("existing hook content preserved");

    const installedContent = fs.readFileSync(hookPath, "utf-8");
    expect(installedContent).toContain("echo 'running existing linter'");
    expect(installedContent).toContain(HOOK_BLOCK_START);
    expect(installedContent).toContain("scan --staged");

    // Uninstall: removes only the SecureFlow block and preserves existing content
    const unRes = await uninstallHook({ cwd: tempDir });
    expect(unRes.success).toBe(true);
    expect(unRes.message).toContain("existing hook content preserved");

    expect(fs.existsSync(hookPath)).toBe(true);
    const afterUninstall = fs.readFileSync(hookPath, "utf-8");
    expect(afterUninstall).toContain("echo 'running existing linter'");
    expect(afterUninstall).not.toContain(HOOK_BLOCK_START);
    expect(afterUninstall).not.toContain(HOOK_MARKER);
  });

  it("supports configurable blocking severity and rejects invalid severities", async () => {
    initGitRepo(tempDir);

    const invalidRes = await installHook({ cwd: tempDir, severity: "BOGUS" });
    expect(invalidRes.success).toBe(false);
    expect(invalidRes.message).toContain("Invalid --severity");

    const res = await installHook({ cwd: tempDir, severity: "medium" });
    expect(res.success).toBe(true);

    const hookPath = path.join(getGitHooksDir(tempDir), "pre-commit");
    const content = fs.readFileSync(hookPath, "utf-8");
    expect(content).toContain("--fail-on MEDIUM");
  });

  it("restores legacy backup on uninstall if .secureflow.bak exists", async () => {
    initGitRepo(tempDir);
    const hooksDir = getGitHooksDir(tempDir);
    fs.mkdirSync(hooksDir, { recursive: true });
    const hookPath = path.join(hooksDir, "pre-commit");
    const backupPath = `${hookPath}${BACKUP_SUFFIX}`;
    fs.writeFileSync(hookPath, "#!/bin/sh\necho 'new'\n", "utf-8");
    fs.writeFileSync(backupPath, "#!/bin/sh\necho 'legacy backup'\n", "utf-8");

    const unRes = await uninstallHook({ cwd: tempDir });
    expect(unRes.success).toBe(true);
    expect(unRes.message).toContain("Restored previous pre-commit hook from backup");
    expect(fs.readFileSync(hookPath, "utf-8")).toBe("#!/bin/sh\necho 'legacy backup'\n");
    expect(fs.existsSync(backupPath)).toBe(false);
  });

  it("uninstall removes SecureFlow hook when no other hook content exists", async () => {
    initGitRepo(tempDir);
    await installHook({ cwd: tempDir });

    const hooksDir = getGitHooksDir(tempDir);
    const hookPath = path.join(hooksDir, "pre-commit");
    expect(fs.existsSync(hookPath)).toBe(true);

    const unRes = await uninstallHook({ cwd: tempDir });
    expect(unRes.success).toBe(true);
    expect(unRes.message).toContain("Successfully uninstalled");
    expect(fs.existsSync(hookPath)).toBe(false);
  });

  it("uninstall leaves non-SecureFlow hook untouched", async () => {
    initGitRepo(tempDir);
    const hooksDir = getGitHooksDir(tempDir);
    fs.mkdirSync(hooksDir, { recursive: true });
    const hookPath = path.join(hooksDir, "pre-commit");
    fs.writeFileSync(hookPath, "#!/bin/sh\necho 'foreign tool hook'\n", "utf-8");

    const unRes = await uninstallHook({ cwd: tempDir });
    expect(unRes.success).toBe(true);
    expect(unRes.message).toContain("not created by SecureFlow");
    expect(fs.readFileSync(hookPath, "utf-8")).toBe("#!/bin/sh\necho 'foreign tool hook'\n");
  });

  it("scans only staged files in a temporary git repository", () => {
    initGitRepo(tempDir);

    // Unstaged file containing secret logging
    fs.writeFileSync(
      path.join(tempDir, "unstaged.ts"),
      "console.log(process.env.AWS_SECRET_ACCESS_KEY);\n",
      "utf-8",
    );

    // Staged clean file
    fs.writeFileSync(path.join(tempDir, "clean.ts"), "export const ok = true;\n", "utf-8");
    execFileSync("git", ["add", "clean.ts"], { cwd: tempDir, stdio: "ignore" });

    let stagedFiles = getStagedFiles(tempDir);
    expect(stagedFiles).toEqual(["clean.ts"]);
    expect(stagedFiles).not.toContain("unstaged.ts");

    // Stage a file with a secret-logging violation
    fs.writeFileSync(
      path.join(tempDir, "staged-secret.ts"),
      "console.log(process.env.STRIPE_SECRET_KEY);\n",
      "utf-8",
    );
    execFileSync("git", ["add", "staged-secret.ts"], { cwd: tempDir, stdio: "ignore" });

    stagedFiles = getStagedFiles(tempDir);
    expect(stagedFiles).toContain("staged-secret.ts");
    expect(stagedFiles).not.toContain("unstaged.ts");

    const content = readStagedContent("staged-secret.ts", tempDir);
    expect(content).not.toBeNull();
    const scanResult = scanFile("staged-secret.ts", content!);
    expect(scanResult.violations.length).toBeGreaterThan(0);
  });

  it("printHookHelp displays install-hook and uninstall-hook usage instructions", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    printHookHelp();
    expect(logSpy).toHaveBeenCalled();
    const text = logSpy.mock.calls.map((c) => c[0]).join("\n");
    expect(text).toContain("secureflow install-hook");
    expect(text).toContain("secureflow uninstall-hook");
    logSpy.mockRestore();
  });
});
