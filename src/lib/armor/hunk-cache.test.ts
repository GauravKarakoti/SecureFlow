import { describe, expect, it } from "vitest";
import { compareHunkHashes, extractPatchHunkHashes } from "./hunk-cache";

describe("hunk-cache (#2514)", () => {
  it("produces identical hunk hashes when only line numbers shift", () => {
    const patchA = [
      "@@ -10,3 +10,3 @@",
      " const a = 1;",
      "-const b = 2;",
      "+const b = 3;",
    ].join("\n");

    const patchB = [
      "@@ -42,3 +45,3 @@",
      " const a = 1;",
      "-const b = 2;",
      "+const b = 3;",
    ].join("\n");

    const hunksA = extractPatchHunkHashes("src/math.ts", patchA);
    const hunksB = extractPatchHunkHashes("src/math.ts", patchB);
    expect(hunksA).toHaveLength(1);
    expect(hunksA[0]?.hash).toBe(hunksB[0]?.hash);
    expect(hunksB[0]?.startLine).toBe(45);
  });

  it("classifies UNCHANGED, MODIFIED, and ADDED hunks and reports saved bytes/tokens", () => {
    const patch1 = [
      "@@ -1,2 +1,3 @@",
      " import x from 'x';",
      "+const safe = true;",
      "@@ -20,2 +21,3 @@",
      " function run() {}",
      "+const v = 1;",
    ].join("\n");

    const prior = extractPatchHunkHashes("src/app.ts", patch1);

    const patch2 = [
      "@@ -5,2 +5,3 @@",
      " import x from 'x';",
      "+const safe = true;",
      "@@ -20,2 +21,3 @@",
      " function run() {}",
      "+const v = 2;",
    ].join("\n");

    const current = [
      ...extractPatchHunkHashes("src/app.ts", patch2),
      ...extractPatchHunkHashes("src/new.ts", "@@ -0,0 +1,1 @@\n+export const k = 1;"),
    ];

    const plan = compareHunkHashes(current, {
      "src/app.ts": prior.map((h) => h.hash),
    });

    expect(plan.totalHunks).toBe(3);
    expect(plan.skipHunks).toHaveLength(1);
    expect(plan.skipHunks[0]?.status).toBe("UNCHANGED");
    expect(plan.keepHunks.map((h) => h.status)).toEqual(["MODIFIED", "ADDED"]);
    expect(plan.savedBytes).toBeGreaterThan(0);
    expect(plan.savedTokens).toBeGreaterThan(0);
  });
});
