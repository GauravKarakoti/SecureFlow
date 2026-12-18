import { describe, expect, it } from "vitest";
import {
  buildInverseUnifiedDiff,
  detectOverlappingHunks,
  verifyMultiFilePatchWithRollback,
} from "./multi-hunk-verifier";
import { applyUnifiedPatchWithConflictDetection, parseUnifiedDiff } from "./patch-applier";

describe("multi-hunk-verifier", () => {
  it("detects overlapping hunks before mutating source", () => {
    const overlappingPatch = [
      "--- a/src/app.ts",
      "+++ b/src/app.ts",
      "@@ -1,3 +1,3 @@",
      " const a = 1;",
      "-const b = 2;",
      "+const b = 20;",
      " const c = 3;",
      "@@ -2,2 +2,2 @@",
      "-const b = 2;",
      "+const b = 200;",
      " const c = 3;",
    ].join("\n");

    const parsed = parseUnifiedDiff(overlappingPatch);
    const overlaps = detectOverlappingHunks(parsed.hunks);
    expect(overlaps).toHaveLength(1);
    expect(overlaps[0].message).toContain("overlaps");

    const directRes = applyUnifiedPatchWithConflictDetection(
      "const a = 1;\nconst b = 2;\nconst c = 3;\n",
      overlappingPatch,
    );
    expect(directRes.success).toBe(false);
    expect(directRes.conflicts[0].message).toContain("overlaps");
  });

  it("verifies clean multi-file patches and SHA-256 round-trip rollback identity", () => {
    const files = {
      "src/a.ts": "line1\nline2\nline3\n",
      "src/b.ts": "alpha\nbeta\ngamma\n",
    };
    const patchA = [
      "--- a/src/a.ts",
      "+++ b/src/a.ts",
      "@@ -1,3 +1,3 @@",
      " line1",
      "-line2",
      "+line2_fixed",
      " line3",
    ].join("\n");
    const patchB = [
      "--- a/src/b.ts",
      "+++ b/src/b.ts",
      "@@ -1,3 +1,3 @@",
      " alpha",
      "-beta",
      "+beta_fixed",
      " gamma",
    ].join("\n");

    const verification = verifyMultiFilePatchWithRollback(files, [
      { filePath: "src/a.ts", patch: patchA },
      { filePath: "src/b.ts", patch: patchB },
    ]);

    expect(verification.allValid).toBe(true);
    expect(verification.rollbackVerified).toBe(true);
    expect(verification.files).toHaveLength(2);
    expect(verification.files[0].rolledBackSha256).toBe(verification.files[0].originalSha256);
    expect(verification.files[0].patchedSha256).not.toBe(verification.files[0].originalSha256);
  });

  it("reports failure when rollback or target file verification fails", () => {
    const verification = verifyMultiFilePatchWithRollback(
      { "src/a.ts": "only one line\n" },
      [
        {
          filePath: "src/missing.ts",
          patch: "--- a/src/missing.ts\n+++ b/src/missing.ts\n@@ -1,1 +1,1 @@\n-x\n+y\n",
        },
      ],
    );
    expect(verification.allValid).toBe(false);
    expect(verification.rollbackVerified).toBe(false);
    expect(buildInverseUnifiedDiff("")).toBe("");
  });
});
