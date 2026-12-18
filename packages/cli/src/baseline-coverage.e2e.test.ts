import { beforeAll, afterEach, describe, it, expect } from "vitest";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
const cli = path.resolve(import.meta.dirname, "../dist/index.js");
const temporary: string[] = [];
beforeAll(() => {
  execFileSync(process.platform === "win32" ? "npm.cmd" : "npm", ["run", "build"], {
    cwd: path.resolve(import.meta.dirname, ".."),
    shell: process.platform === "win32",
    stdio: "pipe",
  });
}, 60000);
afterEach(() => {
  for (const directory of temporary.splice(0))
    fs.rmSync(directory, { recursive: true, force: true });
});
function run(cwd: string, args: string[]) {
  return spawnSync(process.execPath, [cli, "baseline", ...args, "--local"], {
    cwd,
    encoding: "utf8",
    timeout: 30000,
    env: { ...process.env, CI: "true", NO_COLOR: "1" },
  });
}
describe("baseline CLI scan coverage", () => {
  it("uses staged content, preserves unscanned findings, and prunes deletion only explicitly", () => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "sf-coverage-"));
    temporary.push(cwd);
    execFileSync("git", ["init"], { cwd, stdio: "pipe" });
    for (const file of ["a.js", "b.js"])
      fs.writeFileSync(path.join(cwd, file), "console.log(process.env.SECRET_TOKEN);");
    expect(run(cwd, ["create"]).status).toBe(0);
    const read = () =>
      JSON.parse(fs.readFileSync(path.join(cwd, ".secureflow-baseline.json"), "utf8"));
    expect(new Set(read().violations.map((entry: { path: string }) => entry.path))).toEqual(
      new Set(["a.js", "b.js"]),
    );
    fs.writeFileSync(path.join(cwd, "a.js"), 'console.log("clean");');
    execFileSync("git", ["add", "a.js"], { cwd });
    // The worktree has a finding again; only its staged clean snapshot is scanned.
    fs.writeFileSync(path.join(cwd, "a.js"), "console.log(process.env.SECRET_TOKEN);");
    expect(run(cwd, ["update", "--staged"]).status).toBe(0);
    expect(new Set(read().violations.map((entry: { path: string }) => entry.path))).toEqual(
      new Set(["b.js"]),
    );
    fs.unlinkSync(path.join(cwd, "b.js"));
    expect(run(cwd, ["update"]).status).toBe(0);
    expect(read().violations.some((entry: { path: string }) => entry.path === "b.js")).toBe(true);
    expect(run(cwd, ["update", "--prune-deleted"]).status).toBe(0);
    expect(read().violations.some((entry: { path: string }) => entry.path === "b.js")).toBe(false);
  });
  it("refuses to replace malformed existing baselines", () => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "sf-invalid-baseline-"));
    temporary.push(cwd);
    execFileSync("git", ["init"], { cwd, stdio: "pipe" });
    const target = path.join(cwd, ".secureflow-baseline.json");
    const original = '{"version":1,"violations":[{"path":"a.js"}]}';
    fs.writeFileSync(target, original);
    expect(run(cwd, ["update"]).status).toBe(1);
    expect(fs.readFileSync(target, "utf8")).toBe(original);
  });

  it("creates fingerprint-only baseline without code/secrets, exits non-zero only on new findings, and reports fixed stale entries (#2649)", () => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "sf-baseline-e2e-2649-"));
    temporary.push(cwd);

    const legacySecret = ["ghp", "legacyTokenValue1234567890abcdef"].join("_");
    const legacyCodeA = `const tokenA = "${legacySecret}";\nconsole.log("Token:", process.env.SECRET_A);\n`;
    const legacyCodeB = `console.log("SecretB:", process.env.SECRET_B);\n`;

    fs.writeFileSync(path.join(cwd, "legacy-a.js"), legacyCodeA);
    fs.writeFileSync(path.join(cwd, "legacy-b.js"), legacyCodeB);

    // 1. Create custom baseline file
    const createRes = run(cwd, ["create", "custom-baseline.json"]);
    expect(createRes.status).toBe(0);

    const baselinePath = path.join(cwd, "custom-baseline.json");
    const rawJson = fs.readFileSync(baselinePath, "utf8");
    const parsed = JSON.parse(rawJson);
    expect(parsed.violations.length).toBeGreaterThanOrEqual(2);

    // Must never leak raw code snippets or secret values
    expect(rawJson).not.toContain(legacySecret);
    expect(rawJson).not.toContain("const tokenA");
    expect(rawJson).not.toContain("SECRET_A");
    expect(rawJson).not.toContain('"snippet"');

    // 2. Apply baseline with no new findings -> exit code 0
    const scanExisting = spawnSync(
      process.execPath,
      [cli, ".", "--baseline", "custom-baseline.json", "--local"],
      {
        cwd,
        encoding: "utf8",
        timeout: 30000,
        env: { ...process.env, CI: "true", NO_COLOR: "1" },
      },
    );
    expect(scanExisting.status).toBe(0);
    expect(scanExisting.stdout).toContain("0 new");

    // 3. Introduce a new violation missing from baseline -> fails exit code 1
    fs.writeFileSync(path.join(cwd, "new-file.js"), "console.log(process.env.NEW_SECRET_TOKEN);\n");
    const scanNew = spawnSync(
      process.execPath,
      [cli, ".", "--baseline", "custom-baseline.json", "--local"],
      {
        cwd,
        encoding: "utf8",
        timeout: 30000,
        env: { ...process.env, CI: "true", NO_COLOR: "1" },
      },
    );
    expect(scanNew.status).toBe(1);

    // 4. Remove new violation and fix legacy-b.js -> exit code 0 and fixed findings summary reported
    fs.unlinkSync(path.join(cwd, "new-file.js"));
    fs.writeFileSync(path.join(cwd, "legacy-b.js"), 'console.log("safe now");\n');
    const scanFixed = spawnSync(
      process.execPath,
      [cli, ".", "--baseline", "custom-baseline.json", "--local"],
      {
        cwd,
        encoding: "utf8",
        timeout: 30000,
        env: { ...process.env, CI: "true", NO_COLOR: "1" },
      },
    );
    expect(scanFixed.status).toBe(0);
    expect(scanFixed.stdout).toMatch(/Fixed findings: 1 baselined finding\(s\) disappeared/i);
    expect(scanFixed.stdout).toContain("legacy-b.js");
  }, 30000);
});
