import { describe, expect, it } from "vitest";
import {
  DEFAULT_MAX_LINE_LENGTH,
  filterContentLongLines,
  filterFileChangesForLongLines,
  filterPatchLongLines,
  formatLongLineSkipNotice,
  resolveMaxLineLength,
} from "./long-line-guard";
import { parseSecureFlowConfig } from "./gate-config";
import { scanFileWithPatternRules } from "@/lib/rules/pattern-rules";
import { precheckFilePatch } from "@/lib/armor/precheck";

/**
 * Generates a realistic synthetic minified JavaScript bundle line containing valid code patterns
 * that would normally trigger regex rules (e.g. eval(), innerHTML, token assignments).
 */
function buildMinifiedJsLine(totalLength: number): string {
  const repeatedChunk =
    'var a=1;function f(x){return x.innerHTML="ok";}(0,eval)("1+1");console.log("ok");';
  const count = Math.ceil(totalLength / repeatedChunk.length);
  return repeatedChunk.repeat(count).slice(0, totalLength);
}

describe("Long / Minified Line Guard (#2920)", () => {
  it("resolves configurable maxLineLength from gate config and environment", () => {
    expect(resolveMaxLineLength()).toBe(DEFAULT_MAX_LINE_LENGTH);
    expect(resolveMaxLineLength({ maxLineLength: 1024 })).toBe(1024);
    expect(resolveMaxLineLength({ scanner: { maxLineLength: 4096 } })).toBe(4096);

    const parsedConfig = parseSecureFlowConfig(
      JSON.stringify({
        blockOn: "CRITICAL",
        scanner: { maxLineLength: 1500 },
      }),
    );
    expect(parsedConfig.maxLineLength).toBe(1500);
    expect(resolveMaxLineLength(parsedConfig)).toBe(1500);
  });

  it("skips lines above threshold before regex pattern rules while preserving normal line numbers and determinism", () => {
    const minifiedLine = buildMinifiedJsLine(250_000);
    expect(minifiedLine.length).toBe(250_000);

    const patch = [
      "@@ -0,0 +1,4 @@",
      "+const normalFirst = 1;",
      `+${minifiedLine}`,
      "+const unsafe = eval(userInput);",
      "+const normalLast = true;",
    ].join("\n");

    const file = {
      filename: "dist/app.bundle.js",
      patch,
    };

    const filteredFirst = filterFileChangesForLongLines([file], { maxLineLength: 2_000 });
    const filteredSecond = filterFileChangesForLongLines([file], { maxLineLength: 2_000 });

    expect(filteredFirst).toEqual(filteredSecond);
    expect(filteredFirst.summary.totalSkippedLines).toBe(1);
    expect(filteredFirst.summary.files).toEqual([
      {
        filename: "dist/app.bundle.js",
        skippedLines: 1,
        maxObservedLength: 250_000,
      },
    ]);

    // Line 2 (minified 250k line with eval + innerHTML) must NOT produce findings once filtered;
    // normal line 3 (`eval(userInput)`) MUST still be flagged cleanly at lineStart === 3!
    const patternFindings = scanFileWithPatternRules(filteredFirst.files[0]!, {
      repositoryId: "repo-1",
    });
    expect(patternFindings).toHaveLength(1);
    expect(patternFindings[0]?.lineStart).toBe(3);
    expect(patternFindings[0]?.matchedSignatures).toContain("SEC_JS_EVAL_USAGE");

    // Precheck regex secret rules also safely skip the 250k line while checking normal lines
    const precheckFindings = precheckFilePatch(
      filteredFirst.files[0]!.filename,
      filteredFirst.files[0]!.patch,
    );
    expect(precheckFindings).toEqual([]);

    // Verify summary notice reports skipped line counts and file name
    const notice = formatLongLineSkipNotice(filteredFirst.summary);
    expect(notice).toContain("1 long line skipped");
    expect(notice).toContain("1 file");
    expect(notice).toContain("dist/app.bundle.js");
    expect(notice).toContain("250,000 chars");
  });

  it("leaves normal files untouched with zero skipped lines", () => {
    const patch = ["@@ -1,2 +1,3 @@", " const a = 1;", "+const b = eval(rawInput);"].join("\n");

    const { files, summary } = filterFileChangesForLongLines([{ filename: "src/app.ts", patch }]);
    expect(summary.totalSkippedLines).toBe(0);
    expect(summary.files).toEqual([]);
    expect(files[0]!.patch).toBe(patch);
    expect(formatLongLineSkipNotice(summary)).toBe("");

    const findings = scanFileWithPatternRules(files[0]!);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.lineStart).toBe(2);
  });

  it("preserves exact line numbering in filterContentLongLines and filterPatchLongLines", () => {
    const content = ["line1", "x".repeat(5_000), "line3", "y".repeat(3_000), "line5"].join("\n");
    const contentRes = filterContentLongLines(content, 200);
    expect(contentRes.skippedLines).toBe(2);
    expect(contentRes.maxObservedLength).toBe(5_000);
    expect(contentRes.content.split("\n")).toEqual(["line1", "", "line3", "", "line5"]);

    const patchRes = filterPatchLongLines(
      ["@@ -10,3 +10,3 @@", " ctx", `+${"a".repeat(300)}`, "+normal();"].join("\n"),
      200,
    );
    expect(patchRes.skippedLines).toBe(1);
    expect(patchRes.patch).toContain("@@ -10,3 +10,3 @@\n ctx\n+\n+normal();");
  });
});
