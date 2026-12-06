import { describe, expect, it } from "vitest";
import { verifyUnifiedPatchSafety } from "./patch-safety";

describe("patch-safety (#2473)", () => {
  it("accepts a well-formed scoped unified diff", () => {
    const diff = [
      "--- a/src/db/users.ts",
      "+++ b/src/db/users.ts",
      "@@ -10,3 +10,3 @@",
      " function getUser(id: string) {",
      "-  return db.query(`SELECT * FROM users WHERE id = ${id}`);",
      "+  return db.query(\"SELECT * FROM users WHERE id = $1\", [id]);",
      " }",
    ].join("\n");

    const res = verifyUnifiedPatchSafety(diff, {
      expectedPath: "src/db/users.ts",
      targetLine: 11,
      windowRadius: 10,
      maxDeletedLines: 5,
    });

    expect(res.safe).toBe(true);
    expect(res.violations).toEqual([]);
    expect(res.hunkCount).toBe(1);
    expect(res.addedLines).toBe(1);
    expect(res.deletedLines).toBe(1);
  });

  it("rejects path traversal, symlink mutations, binary diffs, and hunk mismatches", () => {
    const unsafe = [
      "--- a/../../etc/passwd",
      "+++ b/../../etc/passwd",
      "new file mode 120000",
      "GIT binary patch",
      "@@ -1,2 +1,1 @@",
      "-old line",
    ].join("\n");

    const res = verifyUnifiedPatchSafety(unsafe, { expectedPath: "src/app.ts" });
    expect(res.safe).toBe(false);
    const codes = res.violations.map((v) => v.code);
    expect(codes).toEqual(
      expect.arrayContaining([
        "PATH_TRAVERSAL",
        "UNSAFE_FILE_MODE",
        "BINARY_PATCH",
        "HUNK_COUNT_MISMATCH",
        "TARGET_PATH_MISMATCH",
      ]),
    );
  });

  it("rejects out-of-window edits and excessive deletions", () => {
    const diff = [
      "--- a/src/auth.ts",
      "+++ b/src/auth.ts",
      "@@ -80,3 +80,1 @@",
      "-line1",
      "-line2",
      " line3",
    ].join("\n");

    const res = verifyUnifiedPatchSafety(diff, {
      targetLine: 10,
      windowRadius: 5,
      maxDeletedLines: 1,
    });
    expect(res.safe).toBe(false);
    expect(res.violations.map((v) => v.code)).toEqual([
      "OUT_OF_WINDOW_EDIT",
      "EXCESSIVE_DELETION",
    ]);
  });
});
