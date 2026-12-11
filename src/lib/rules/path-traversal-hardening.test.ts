import { describe, expect, it } from "vitest";
import { analyzePathTraversalHardening } from "./path-traversal-hardening";

describe("path-traversal-hardening (#2687)", () => {
  it("flags unbounded fs/path operations and Zip-Slip archive extraction", () => {
    const findings = analyzePathTraversalHardening([
      {
        filename: "src/api/files.ts",
        patch: [
          "@@ -1,1 +1,4 @@",
          "+const full = path.join(BASE_DIR, req.query.filename);",
          "+zip.extractAllTo(destDir, true);",
        ].join("\n"),
      },
    ]);

    expect(findings.map((f) => f.ruleId)).toEqual([
      "PATH_TRAVERSAL_UNBOUNDED_JOIN",
      "PATH_TRAVERSAL_ZIP_SLIP",
    ]);
    expect(findings.every((f) => f.cwe === "CWE-22")).toBe(true);
  });

  it("suppresses findings when containment guard is present", () => {
    const findings = analyzePathTraversalHardening([
      {
        filename: "src/api/safe-files.ts",
        patch: [
          "@@ -1,1 +1,4 @@",
          "+const target = path.resolve(BASE_DIR, req.query.filename);",
          "+if (!target.startsWith(BASE_DIR + path.sep)) throw new Error('traversal');",
        ].join("\n"),
      },
    ]);
    expect(findings).toEqual([]);
  });
});
