import { describe, expect, it } from "vitest";
import {
  applyEolPreservingReplacement,
  detectFileLineEndingStyle,
  executeAtomicMultiFilePatchBatch,
  matchContextLineNormalized,
} from "./eol-atomic-batch-guard";
import { applyUnifiedPatchWithConflictDetection } from "./patch-applier";
import { verifyAndApplyAtomicPatchBatch } from "./patch-safety";

describe("eol-atomic-batch-guard (#3378)", () => {
  it("preserves CRLF endings and missing trailing newline when applying LF patches", () => {
    const crlfNoEof = "const a = 1;\r\nconst b = 2;\r\nconst c = 3;";
    expect(detectFileLineEndingStyle(crlfNoEof).style).toBe("crlf");
    expect(detectFileLineEndingStyle(crlfNoEof).hasTrailingNewline).toBe(false);

    const lfPatch = [
      "--- a/src/sample.ts",
      "+++ b/src/sample.ts",
      "@@ -1,3 +1,3 @@",
      " const a = 1;",
      "-const b = 2;",
      "+const b = 42;",
      " const c = 3;",
      "\\ No newline at end of file",
    ].join("\n");

    const applied = applyUnifiedPatchWithConflictDetection(crlfNoEof, lfPatch, {
      expectedFilePath: "src/sample.ts",
      preserveEol: true,
    });
    expect(applied.success).toBe(true);
    expect(applied.patchedContent).toBe("const a = 1;\r\nconst b = 42;\r\nconst c = 3;");
    expect(applied.patchedContent?.includes("\r\n")).toBe(true);

    const rendered = applyEolPreservingReplacement(crlfNoEof, ["line1", "line2"]);
    expect(rendered).toBe("line1\r\nline2");
  });

  it("matches context lines with whitespace tolerance without loosening semantic tokens", () => {
    expect(matchContextLineNormalized("  const x = 1;  ", "  const x = 1;", true)).toBe(true);
    expect(matchContextLineNormalized("\tconst x = 1;", "  const x = 1;", true)).toBe(true);
    expect(matchContextLineNormalized("  const x = 2;", "  const x = 1;", true)).toBe(false);
    expect(matchContextLineNormalized("  const x = 1;  ", "  const x = 1;", false)).toBe(false);
  });

  it("rolls back entire multi-file patch batch if one file fails safety or context", () => {
    const fileA = "export const a = 1;\n";
    const fileB = "export const b = 1;\n";

    const goodPatchA = [
      "--- a/src/a.ts",
      "+++ b/src/a.ts",
      "@@ -1,1 +1,1 @@",
      "-export const a = 1;",
      "+export const a = 2;",
      "",
    ].join("\n");

    const unsafeTraversalB = [
      "--- a/../../etc/shadow",
      "+++ b/../../etc/shadow",
      "@@ -1,1 +1,1 @@",
      "-export const b = 1;",
      "+export const b = 2;",
      "",
    ].join("\n");

    const failedBatch = verifyAndApplyAtomicPatchBatch([
      { filePath: "src/a.ts", originalContent: fileA, patch: goodPatchA },
      { filePath: "src/b.ts", originalContent: fileB, patch: unsafeTraversalB },
    ]);

    expect(failedBatch.applied).toBe(false);
    expect(failedBatch.failedFilePaths).toEqual(["src/b.ts"]);
    expect(failedBatch.files[0]?.patchedContent).toBe(fileA);
    expect(failedBatch.rollbackManifest.every((r) => r.rolledBack)).toBe(true);
    expect(failedBatch.rollbackManifest[0]?.beforeSha256).toBe(
      failedBatch.rollbackManifest[0]?.afterSha256,
    );

    const goodPatchB = [
      "--- a/src/b.ts",
      "+++ b/src/b.ts",
      "@@ -1,1 +1,1 @@",
      "-export const b = 1;",
      "+export const b = 2;",
      "",
    ].join("\n");

    const cleanBatch = executeAtomicMultiFilePatchBatch([
      { filePath: "src/a.ts", originalContent: fileA, patch: goodPatchA },
      { filePath: "src/b.ts", originalContent: fileB, patch: goodPatchB },
    ]);
    expect(cleanBatch.applied).toBe(true);
    expect(cleanBatch.files[0]?.patchedContent).toBe("export const a = 2;\n");
    expect(cleanBatch.files[1]?.patchedContent).toBe("export const b = 2;\n");
    expect(cleanBatch.rollbackManifest.every((r) => !r.rolledBack)).toBe(true);
  });
});
