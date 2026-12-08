import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import {
  CLI_COMMANDS,
  CLI_GLOBAL_FLAGS,
  SUPPORTED_SHELLS,
  generateCompletionScript,
  handleCompletionCommand,
  isSupportedShell,
} from "./completion.js";

describe("CLI shell completion (#2538)", () => {
  it("recognizes only supported shells bash, zsh, and fish", () => {
    expect(isSupportedShell("bash")).toBe(true);
    expect(isSupportedShell("zsh")).toBe(true);
    expect(isSupportedShell("fish")).toBe(true);
    expect(isSupportedShell("FISH")).toBe(true);
    expect(isSupportedShell("powershell")).toBe(false);
    expect(isSupportedShell(undefined)).toBe(false);
  });

  it("registers every CLI command handled in packages/cli/src/index.ts", () => {
    const indexSrc = fs.readFileSync(path.join(__dirname, "index.ts"), "utf8");
    const expectedCommands = [
      "scan",
      "watch",
      "install-hook",
      "uninstall-hook",
      "hook",
      "validate",
      "init",
      "doctor",
      "mcp",
      "sbom",
      "explain",
      "remediate",
      "baseline",
      "cache-clear",
      "cache-prune",
      "cache-stats",
      "completion",
    ];
    const registeredNames = new Set(CLI_COMMANDS.map((cmd) => cmd.name));

    for (const cmd of expectedCommands) {
      expect(registeredNames.has(cmd)).toBe(true);
      expect(indexSrc).toContain(cmd);
    }
  });

  it.each([...SUPPORTED_SHELLS])(
    "includes every registered command, subcommand, and flag in %s completion script",
    (shell) => {
      const script = generateCompletionScript(shell);

      for (const cmd of CLI_COMMANDS) {
        expect(script).toContain(cmd.name);
        for (const sub of cmd.subcommands ?? []) {
          expect(script).toContain(sub.name);
        }
        for (const flag of cmd.flags ?? []) {
          const expectedFlagToken = shell === "fish" ? flag.long.replace(/^--/, "") : flag.long;
          expect(script).toContain(expectedFlagToken);
        }
      }

      for (const globalFlag of CLI_GLOBAL_FLAGS) {
        const expectedGlobalToken =
          shell === "fish" ? globalFlag.long.replace(/^--/, "") : globalFlag.long;
        expect(script).toContain(expectedGlobalToken);
      }
    },
  );

  it("generates a bash script with valid shell syntax and expected markers", () => {
    const script = generateCompletionScript("bash");
    expect(script).toContain("_secureflow_completions()");
    expect(script).toContain("complete -o default -F _secureflow_completions secureflow");
    expect(script).toContain("complete -o default -F _secureflow_completions secureflow-cli");

    // Validate bash syntax natively using `bash -n`
    execFileSync("bash", ["-n"], { input: script, encoding: "utf8" });
  });

  it("generates valid zsh and fish completion headers and commands", () => {
    const zshScript = generateCompletionScript("zsh");
    expect(zshScript.startsWith("#compdef secureflow secureflow-cli")).toBe(true);
    expect(zshScript).toContain("_describe -t commands 'secureflow commands' commands");
    expect(zshScript).toContain("_describe -t subcommands 'hook subcommands' subcommands");

    const fishScript = generateCompletionScript("fish");
    expect(fishScript).toContain("complete -c secureflow -f");
    expect(fishScript).toContain("complete -c secureflow-cli -f");
    expect(fishScript).toContain("__fish_seen_subcommand_from baseline");
  });

  it("handles valid, help, missing, and unsupported shell invocations cleanly", () => {
    for (const shell of SUPPORTED_SHELLS) {
      const res = handleCompletionCommand([shell]);
      expect(res.exitCode).toBe(0);
      expect(res.stdout).toContain(shell);
      expect(res.stderr).toBeUndefined();
    }

    const helpRes = handleCompletionCommand(["--help"]);
    expect(helpRes.exitCode).toBe(0);
    expect(helpRes.stdout).toContain("secureflow completion <bash|zsh|fish>");

    const missingRes = handleCompletionCommand([]);
    expect(missingRes.exitCode).toBe(1);
    expect(missingRes.stderr).toContain("Missing shell argument");

    const invalidRes = handleCompletionCommand(["powershell"]);
    expect(invalidRes.exitCode).toBe(1);
    expect(invalidRes.stderr).toContain('Unsupported shell "powershell"');
  });
});
