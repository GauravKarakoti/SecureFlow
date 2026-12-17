import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { resolveCliVersion } from "./version.js";

const CLI_DIR = path.resolve(import.meta.dirname, "..");
const PKG_VERSION = (
  JSON.parse(fs.readFileSync(path.join(CLI_DIR, "package.json"), "utf8")) as { version: string }
).version;

describe("CLI version resolution", () => {
  const originalEnv = process.env.SECUREFLOW_CLI_VERSION;

  afterEach(() => {
    if (originalEnv === undefined) {
      delete process.env.SECUREFLOW_CLI_VERSION;
    } else {
      process.env.SECUREFLOW_CLI_VERSION = originalEnv;
    }
  });

  it("reads the version from packages/cli/package.json by default", () => {
    delete process.env.SECUREFLOW_CLI_VERSION;
    expect(resolveCliVersion()).toBe(PKG_VERSION);
  });

  it("respects SECUREFLOW_CLI_VERSION override when set", () => {
    process.env.SECUREFLOW_CLI_VERSION = "9.9.9-test";
    expect(resolveCliVersion()).toBe("9.9.9-test");
  });

  it("prints the release version for --version and -V without failing", () => {
    const cliEntry = path.join(CLI_DIR, "src", "index.ts");
    const tsxBin = path.resolve(CLI_DIR, "../../node_modules/.bin/tsx");

    for (const flag of ["--version", "-V"]) {
      const res = spawnSync(tsxBin, [cliEntry, flag], {
        cwd: CLI_DIR,
        encoding: "utf8",
      });
      expect(res.status).toBe(0);
      expect(res.stdout.trim()).toBe(PKG_VERSION);
    }
  });
});
