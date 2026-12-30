import { describe, expect, it } from "vitest";
import {
  detectMinifiedBundleCharacteristics,
  extractAstBalancedSubHunk,
  sliceOversizedCodeLine,
} from "./minified-hunk-packer";
import { filterAndInspectMinifiedFiles } from "./long-line-guard";
import { packMinifiedSafeDiffHunksWithinBudget } from "./token-packer";

describe("minified-bundle long-line slicer & AST-preserving hunk token-packer", () => {
  it("classifies minified JS bundles vs normal TypeScript sources and slices oversized lines on delimiters", () => {
    const minified = "var a=1;function f(x){return x+1;}".repeat(80);
    const minReport = detectMinifiedBundleCharacteristics(minified, "dist/vendor.min.js");
    expect(minReport.likelyMinified).toBe(true);

    const normal = ["export function add(a: number, b: number) {", "  return a + b;", "}"].join(
      "\n",
    );
    const normalReport = detectMinifiedBundleCharacteristics(normal, "src/math.ts");
    expect(normalReport.likelyMinified).toBe(false);

    const slices = sliceOversizedCodeLine(minified, 120, 4);
    expect(slices.length).toBeGreaterThan(1);
    expect(slices.length).toBeLessThanOrEqual(4);
    expect(slices.every((s) => s.length <= 120)).toBe(true);
    expect(slices[0]?.endsWith(";") || slices[0]?.endsWith("}")).toBe(true);
  });

  it("preserves AST brace-balanced boundaries when extracting oversized hunks", () => {
    const code = [
      "export function verifyToken(raw: string) {",
      "  if (!raw) return false;",
      "  return raw.startsWith('sf_');",
      "}",
      "export function insecureHelper(input: string) {",
      "  return eval(input);",
      "}",
    ].join("\n");

    const trimmed = extractAstBalancedSubHunk(code, 115);
    expect(trimmed.truncated).toBe(true);
    expect(trimmed.balancedBoundary).toBe(true);
    expect(trimmed.content).toContain("export function verifyToken");
    expect(trimmed.content.trimEnd().endsWith("}")).toBe(true);
  });

  it("integrates into filterAndInspectMinifiedFiles and packMinifiedSafeDiffHunksWithinBudget", () => {
    const minifiedBundleLine = "function g(z){return eval(z);}".repeat(100);
    const inspection = filterAndInspectMinifiedFiles(
      [
        {
          filename: "dist/app.min.js",
          patch: `@@ -0,0 +1,2 @@\n+${minifiedBundleLine}\n+const safe = 1;\n`,
        },
        {
          filename: "src/auth/login.ts",
          patch: "@@ -1,1 +1,2 @@\n+const ok = true;\n",
        },
      ],
      { maxLineLength: 2_000 },
    );

    expect(inspection.summary.totalSkippedLines).toBe(1);
    expect(inspection.minifiedFiles).toContain("dist/app.min.js");
    expect(inspection.minifiedFiles).not.toContain("src/auth/login.ts");

    const packed = packMinifiedSafeDiffHunksWithinBudget(
      [
        {
          file: "dist/vendor.min.js",
          startLine: 1,
          content: "var a=1;".repeat(400),
        },
        {
          file: "src/auth/session.ts",
          startLine: 10,
          content: [
            "export function check(tok: string) {",
            "  return jwt.verify(tok, secret);",
            "}",
            "export function extraLargeTail() {",
            "  " + "x".repeat(400),
            "}",
          ].join("\n"),
        },
      ],
      { maxTokens: 60 },
    );

    expect(packed.minifiedFilesSkipped).toContain("dist/vendor.min.js");
    expect(packed.packed[0]?.file).toBe("src/auth/session.ts");
    expect(packed.packed[0]?.content.trimEnd().endsWith("}")).toBe(true);
  });
});
