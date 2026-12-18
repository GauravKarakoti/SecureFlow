import { describe, expect, it } from "vitest";
import {
  DEFAULT_CLI_MAX_LINE_LENGTH,
  filterLongLinesForRegex,
  formatScanResults,
  scanFile,
} from "./scanner.js";

function generateMinifiedBundleLine(length: number): string {
  const token = `${["AKIA", "1234567890ABCDEF"].join("")}`;
  const chunk = `console.log("x");var k="${token}";`;
  return chunk.repeat(Math.ceil(length / chunk.length)).slice(0, length);
}

describe("CLI Long / Minified Line Guard (#2920)", () => {
  it("skips lines exceeding maxLineLength before regex rules and preserves normal line detection", () => {
    const minified = generateMinifiedBundleLine(120_000);
    const awsKey = ["AKIA", "9988776655443322"].join("");
    const source = ["// bundle wrapper", minified, `const normalSecret = "${awsKey}";`].join("\n");

    const run1 = scanFile("src/generated.bundle.js", source, undefined, {
      maxLineLength: 1_000,
    });
    const run2 = scanFile("src/generated.bundle.js", source, undefined, {
      maxLineLength: 1_000,
    });

    // Deterministic across runs
    expect(run1).toEqual(run2);
    // Minified line 2 was skipped; normal line 3 MUST still trigger with exact line number 3
    expect(run1.skippedLongLines).toBe(1);
    expect(run1.maxLineLength).toBe(1_000);
    expect(run1.violations).toHaveLength(1);
    expect(run1.violations[0]?.line).toBe(3);
    expect(run1.violations[0]?.ruleId).toBe("hardcoded-aws-key");

    // Text, markdown, and json scan summaries report skipped lines clearly
    const textReport = formatScanResults([run1], "text");
    expect(textReport).toContain("Skipped 1 long line(s) (>1000 chars) in src/generated.bundle.js");

    const mdReport = formatScanResults([run1], "markdown");
    expect(mdReport).toContain("Skipped **1** long/minified line across **1** file");
    expect(mdReport).toContain("src/generated.bundle.js (1 line(s))");

    const jsonReport = JSON.parse(formatScanResults([run1], "json"));
    expect(jsonReport[0].skippedLongLines).toBe(1);
  });

  it("leaves normal source files unaffected with default threshold", () => {
    expect(DEFAULT_CLI_MAX_LINE_LENGTH).toBe(2_000);

    const normalCode = `console.log("DB:", process.env.DB_PASSWORD);`;
    const filtered = filterLongLinesForRegex(normalCode);
    expect(filtered.skippedLines).toBe(0);
    expect(filtered.content).toBe(normalCode);

    const res = scanFile("src/normal.ts", normalCode);
    expect(res.skippedLongLines).toBeUndefined();
    expect(res.violations).toHaveLength(1);
  });
});
