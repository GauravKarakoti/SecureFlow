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
});
