import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  evaluatePackageCoverage,
  formatCoverageSummaryMarkdown,
  main,
  parseCoverageTotal,
  readThresholdsFromConfig,
} from "./write-coverage-summary.mjs";

describe("write-coverage-summary (#2658)", () => {
  let tmpDir: string;
  let origSummaryEnv: string | undefined;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-cov-summary-"));
    origSummaryEnv = process.env.GITHUB_STEP_SUMMARY;
  });

  afterEach(() => {
    if (origSummaryEnv === undefined) {
      delete process.env.GITHUB_STEP_SUMMARY;
    } else {
      process.env.GITHUB_STEP_SUMMARY = origSummaryEnv;
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
    vi.restoreAllMocks();
  });

  it("reads configured coverage thresholds directly from root and CLI Vitest configs", () => {
    const rootThresholds = readThresholdsFromConfig(
      path.resolve(process.cwd(), "vitest.config.ts"),
    );
    const cliThresholds = readThresholdsFromConfig(
      path.resolve(process.cwd(), "packages/cli/vitest.config.ts"),
    );

    expect(rootThresholds).toEqual({
      lines: 78,
      statements: 78,
      functions: 80,
      branches: 70,
    });
    expect(cliThresholds).toEqual({
      lines: 82,
      statements: 82,
      functions: 85,
      branches: 73,
    });
  });

  it("evaluates pass and below-threshold metrics per package and formats Markdown summary", () => {
    const passing = evaluatePackageCoverage({
      name: "secureflow (root)",
      summaryTotal: {
        lines: { pct: 80.16 },
        statements: { pct: 78.9 },
        functions: { pct: 82.09 },
        branches: { pct: 71.08 },
      },
      thresholds: { lines: 78, statements: 78, functions: 80, branches: 70 },
    });

    const failing = evaluatePackageCoverage({
      name: "packages/cli",
      summaryTotal: {
        lines: { pct: 81.5 },
        statements: { pct: 83.2 },
        functions: { pct: 88.0 },
        branches: { pct: 75.0 },
      },
      thresholds: { lines: 82, statements: 82, functions: 85, branches: 73 },
    });

    expect(passing.passed).toBe(true);
    expect(failing.passed).toBe(false);
    expect(failing.metrics?.lines.ok).toBe(false);

    const md = formatCoverageSummaryMarkdown([passing, failing]);
    expect(md).toContain("| `secureflow (root)` | 80.16% (min 78%) ✅ |");
    expect(md).toContain("| `packages/cli` | 81.50% (min 82%) ❌ |");
    expect(md).toContain("❌ Below threshold");
  });

  it("handles missing coverage summaries gracefully and appends to GITHUB_STEP_SUMMARY", () => {
    const summaryPath = path.join(tmpDir, "step-summary.md");
    process.env.GITHUB_STEP_SUMMARY = summaryPath;

    const rootJson = JSON.stringify({
      total: {
        lines: { pct: 80.5 },
        statements: { pct: 79.1 },
        functions: { pct: 82.4 },
        branches: { pct: 72.0 },
      },
    });

    vi.spyOn(process.stdout, "write").mockImplementation(() => true);

    const results = main(["--root-json", rootJson, "--cli-json", ""]);
    expect(results[0]?.passed).toBe(true);
    expect(results[1]?.available).toBe(false);
    expect(parseCoverageTotal("null")).toBeNull();

    const written = fs.readFileSync(summaryPath, "utf8");
    expect(written).toContain("## Test Coverage Summary");
    expect(written).toContain("| `secureflow (root)` |");
    expect(written).toContain("| `packages/cli` | — (min 82%) |");
    expect(written).toContain("⚠️ Unavailable");
  });
});
