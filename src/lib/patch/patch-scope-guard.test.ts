import { describe, expect, it } from "vitest";
import {
  evaluatePatchScopeGuard,
  verifyRemediationPatchWithScope,
} from "./patch-safety";

describe("patch-scope-guard (#2747)", () => {
  it("allows clean, in-scope remediation patches", () => {
    const patch = [
      "--- a/src/lib/auth/verify.ts",
      "+++ b/src/lib/auth/verify.ts",
      "@@ -10,1 +10,1 @@",
      "-const ok = token == expected;",
      "+const ok = timingSafeEqual(Buffer.from(token), Buffer.from(expected));",
    ].join("\n");

    const res = verifyRemediationPatchWithScope(patch, {
      expectedPath: "src/lib/auth/verify.ts",
      allowedFiles: ["src/lib/auth/verify.ts"],
      maxHunks: 3,
      maxAddedLines: 10,
    });

    expect(res.safety.safe).toBe(true);
    expect(res.scope.allowed).toBe(true);
    expect(res.overallAllowed).toBe(true);
  });

  it("blocks scope drift, path traversal, and forbidden security bypasses", () => {
    const patch = [
      "--- a/../secrets.ts",
      "+++ b/../secrets.ts",
      "@@ -1,1 +1,3 @@",
      " const cfg = {};",
      "+// eslint-disable-next-line security/detect-eval",
      "+const agent = { rejectUnauthorized: false };",
    ].join("\n");

    const res = evaluatePatchScopeGuard(patch, {
      allowedFiles: ["src/lib/auth/verify.ts"],
      maxAddedLines: 1,
    });

    expect(res.allowed).toBe(false);
    const codes = res.violations.map((v) => v.code);
    expect(codes).toContain("SCOPE_PATH_TRAVERSAL");
    expect(codes).toContain("SCOPE_TARGET_DRIFT");
    expect(codes).toContain("SCOPE_LINE_DELTA_EXCEEDED");
    expect(codes).toContain("FORBIDDEN_SECURITY_BYPASS");
  });
});
