import { describe, it, expect, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  checkNodeVersionConsistency,
  extractReadmeSupportedNodeMajors,
  extractWorkflowJobNodeVersions,
  parseEnginesMinMajor,
  parseNvmrcMajor,
} from "./check-node-versions.mjs";

const tempDirs: string[] = [];

function makeTempRepo(overrides?: {
  nvmrc?: string | null;
  rootPkg?: Record<string, unknown> | null;
  cliPkg?: Record<string, unknown> | null;
  ciYaml?: string | null;
  readme?: string | null;
}): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-node-check-"));
  tempDirs.push(dir);

  fs.mkdirSync(path.join(dir, "packages/cli"), { recursive: true });
  fs.mkdirSync(path.join(dir, ".github/workflows"), { recursive: true });

  if (overrides?.nvmrc !== null) {
    fs.writeFileSync(path.join(dir, ".nvmrc"), overrides?.nvmrc ?? "22\n", "utf8");
  }

  if (overrides?.rootPkg !== null) {
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify(overrides?.rootPkg ?? { name: "app", engines: { node: ">=22.0.0" } }, null, 2),
      "utf8",
    );
  }

  if (overrides?.cliPkg !== null) {
    fs.writeFileSync(
      path.join(dir, "packages/cli/package.json"),
      JSON.stringify(
        overrides?.cliPkg ?? { name: "secureflow-cli", engines: { node: ">=22.0.0" } },
        null,
        2,
      ),
      "utf8",
    );
  }

  if (overrides?.ciYaml !== null) {
    fs.writeFileSync(
      path.join(dir, ".github/workflows/ci.yml"),
      overrides?.ciYaml ??
        `jobs:
  cli:
    strategy:
      matrix:
        node-version: ["22", "24"]
    steps: []
  test:
    strategy:
      matrix:
        node-version: ["22", "24"]
    steps: []
`,
      "utf8",
    );
  }

  if (overrides?.readme !== null) {
    fs.writeFileSync(
      path.join(dir, "README.md"),
      overrides?.readme ??
        "- **[Node.js 22 LTS or 24 LTS](https://nodejs.org/)** (`>=22.0.0`, supported LTS releases: **22 LTS**, **24 LTS**)\n",
      "utf8",
    );
  }

  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("Node.js version consistency check (#2724)", () => {
  it("passes for the live repository configuration", () => {
    const repoRoot = path.resolve(__dirname, "..");
    const result = checkNodeVersionConsistency(repoRoot);

    expect(result.errors).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.summary.nvmrcMajor).toBe(22);
    expect(result.summary.rootEngines).toBe(">=22.0.0");
    expect(result.summary.cliEngines).toBe(">=22.0.0");
    expect(result.summary.testJobVersions).toEqual([22, 24]);
    expect(result.summary.cliJobVersions).toEqual([22, 24]);
    expect(result.summary.readmeInfo.minMajor).toBe(22);
    expect(result.summary.readmeInfo.ltsMajors).toEqual([22, 24]);
  });

  it("parses .nvmrc, engines ranges, CI YAML matrices, and README versions accurately", () => {
    expect(parseNvmrcMajor("22\n")).toBe(22);
    expect(parseNvmrcMajor("v22.14.0")).toBe(22);
    expect(parseNvmrcMajor("invalid")).toBeNull();

    expect(parseEnginesMinMajor(">=22.0.0")).toBe(22);
    expect(parseEnginesMinMajor("^22.12.0 || ^24.0.0")).toBe(22);
    expect(parseEnginesMinMajor("")).toBeNull();

    expect(
      extractWorkflowJobNodeVersions(
        `jobs:\n  test:\n    strategy:\n      matrix:\n        node-version:\n          - "22"\n          - "24"\n`,
        "test",
      ),
    ).toEqual([22, 24]);

    expect(
      extractReadmeSupportedNodeMajors(
        "- **Node.js 22 LTS or 24 LTS** (`>=22.0.0`, supported LTS releases: **22 LTS**, **24 LTS**)",
      ),
    ).toEqual({ minMajor: 22, ltsMajors: [22, 24] });
  });

  it("fails when .nvmrc disagrees with package engines", () => {
    const dir = makeTempRepo({ nvmrc: "20\n" });
    const result = checkNodeVersionConsistency(dir);

    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("does not match .nvmrc (20)"))).toBe(true);
  });

  it("fails when root or CLI package.json is missing engines.node or drifts", () => {
    const missingCli = makeTempRepo({ cliPkg: { name: "secureflow-cli" } });
    expect(checkNodeVersionConsistency(missingCli).ok).toBe(false);
    expect(checkNodeVersionConsistency(missingCli).errors).toContain(
      "packages/cli/package.json is missing engines.node.",
    );

    const driftedCli = makeTempRepo({
      cliPkg: { name: "secureflow-cli", engines: { node: ">=20.0.0" } },
    });
    const res = checkNodeVersionConsistency(driftedCli);
    expect(res.ok).toBe(false);
    expect(res.errors.some((e) => e.includes("differs from root package.json"))).toBe(true);
  });

  it("fails when CI test job lacks multi-LTS matrix or uses an unsupported Node version", () => {
    const singleVersionCi = makeTempRepo({
      ciYaml: `jobs:\n  cli:\n    strategy:\n      matrix:\n        node-version: ["22"]\n  test:\n    strategy:\n      matrix:\n        node-version: ["22"]\n`,
    });
    const resSingle = checkNodeVersionConsistency(singleVersionCi);
    expect(resSingle.ok).toBe(false);
    expect(resSingle.errors.some((e) => e.includes("multiple supported Node LTS versions"))).toBe(
      true,
    );

    const unsupportedCi = makeTempRepo({
      ciYaml: `jobs:\n  cli:\n    strategy:\n      matrix:\n        node-version: ["20", "22", "24"]\n  test:\n    strategy:\n      matrix:\n        node-version: ["20", "22", "24"]\n`,
    });
    const resUnsupported = checkNodeVersionConsistency(unsupportedCi);
    expect(resUnsupported.ok).toBe(false);
    expect(resUnsupported.errors.some((e) => e.includes("below minimum supported Node 22"))).toBe(
      true,
    );
  });

  it("fails when README omits a CI-tested Node LTS version", () => {
    const staleReadme = makeTempRepo({
      readme: "- **Node.js 22 LTS** (`>=22.0.0`, matches `.nvmrc`)\n",
    });
    const res = checkNodeVersionConsistency(staleReadme);

    expect(res.ok).toBe(false);
    expect(res.errors.some((e) => e.includes("missing CI-tested Node.js LTS version 24"))).toBe(
      true,
    );
  });
});
