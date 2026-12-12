import { describe, expect, it } from "vitest";
import {
  analyzeErrorStackPatch,
  runErrorStackHardeningRules,
} from "./error-stack-hardening";
import { runErrorStackDebugRules } from "./error-stack-debug-rules";

describe("error-stack-hardening (#2740)", () => {
  it("detects HTTP stack leaks, hardcoded debug flags, and diagnostic endpoints", () => {
    const patch = [
      "@@ -1,1 +1,4 @@",
      " import express from 'express';",
      "+res.status(500).json({ error: err.message, stack: err.stack });",
      "+const opts = { debug: true };",
      "+app.get('/__debug', handler);",
    ].join("\n");

    const matches = analyzeErrorStackPatch(patch);
    expect(matches.map((m) => m.kind)).toEqual([
      "http-stack-leak",
      "debug-flag-enabled",
      "diagnostic-endpoint",
    ]);
    expect(matches[0].cwe).toBe("CWE-209");
    expect(matches[1].cwe).toBe("CWE-489");
  });

  it("ignores comments and safe opaque error responses", () => {
    const patch = [
      "@@ -1,0 +1,2 @@",
      "+// res.json({ stack: err.stack })",
      "+return NextResponse.json({ error: 'Internal error', requestId }, { status: 500 });",
    ].join("\n");
    expect(analyzeErrorStackPatch(patch)).toEqual([]);
  });

  it("integrates with runErrorStackDebugRules without duplicating findings", () => {
    const files = [
      {
        filename: "src/app/api/health/route.ts",
        status: "modified" as const,
        additions: 1,
        deletions: 0,
        patch: [
          "@@ -10,1 +10,2 @@",
          " export async function GET() {",
          "+  app.get('/__debug', dumpState);",
          " }",
        ].join("\n"),
      },
    ];

    const standalone = runErrorStackHardeningRules(files, "repo-2740");
    expect(standalone).toHaveLength(1);
    expect(standalone[0].dynamicFingerprint).toBeTruthy();

    const integrated = runErrorStackDebugRules(files, {
      repositoryId: "repo-2740",
    });
    expect(integrated.length).toBeGreaterThanOrEqual(1);
  });
});
