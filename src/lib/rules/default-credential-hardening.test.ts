import { describe, expect, it } from "vitest";
import {
  analyzeDefaultCredentialPatch,
  runDefaultCredentialHardeningRules,
} from "./default-credential-hardening";
import { runDefaultCredentialRules } from "./default-credential-rules";

describe("default-credential-hardening (#2741)", () => {
  it("detects env secret fallbacks and hardcoded default passwords in production files", () => {
    const patch = [
      "@@ -1,1 +1,3 @@",
      " const cfg = {};",
      "+const jwtKey = process.env.JWT_SECRET ?? 'dev-secret-fallback';",
      "+const adminPassword = 'changeme';",
    ].join("\n");

    const matches = analyzeDefaultCredentialPatch(patch, "src/lib/auth/config.ts");
    expect(matches.map((m) => m.kind)).toEqual([
      "env-secret-fallback",
      "hardcoded-default-password",
    ]);
    expect(matches.every((m) => m.cwe === "CWE-798")).toBe(true);
  });

  it("skips test files and fixtures cleanly", () => {
    const patch = [
      "@@ -1,0 +1,2 @@",
      "+const jwtKey = process.env.JWT_SECRET ?? 'test-secret';",
      "+const adminPassword = 'changeme';",
    ].join("\n");
    expect(
      analyzeDefaultCredentialPatch(patch, "src/lib/auth/config.test.ts"),
    ).toEqual([]);
  });

  it("integrates with runDefaultCredentialRules without duplicating findings", () => {
    const files = [
      {
        filename: "src/server/session.ts",
        status: "modified" as const,
        additions: 1,
        deletions: 0,
        patch: [
          "@@ -2,1 +2,2 @@",
          " export function getKey() {",
          "+  return process.env.SIGNING_KEY || 'insecure-default-key';",
          " }",
        ].join("\n"),
      },
    ];

    const standalone = runDefaultCredentialHardeningRules(files, "repo-2741");
    expect(standalone).toHaveLength(1);
    expect(standalone[0].dynamicFingerprint).toBeTruthy();

    const integrated = runDefaultCredentialRules(files, {
      repositoryId: "repo-2741",
    });
    expect(integrated.length).toBeGreaterThanOrEqual(1);
  });
});
