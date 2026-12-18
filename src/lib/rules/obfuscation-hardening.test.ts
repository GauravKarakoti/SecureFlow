import { describe, expect, it } from "vitest";
import {
  analyzeObfuscationHardening,
  analyzeObfuscationHardeningLine,
  runObfuscationHardeningRules,
} from "./obfuscation-hardening";
import { runObfuscationSecurityRules } from "./obfuscation-rules";

describe("obfuscation-hardening (#2693)", () => {
  it("detects eval(Buffer.from(..., 'base64')) and eval(atob(...))", () => {
    const patch = [
      "@@ -1,1 +1,3 @@",
      " const x = 1;",
      "+eval(Buffer.from(payload, 'base64').toString('utf8'));",
      "+new Function(atob(encoded));",
    ].join("\n");

    const matches = analyzeObfuscationHardening(patch);
    expect(matches).toHaveLength(2);
    expect(matches.every((m) => m.kind === "encoded-eval")).toBe(true);
    expect(matches.every((m) => m.cwe === "CWE-95")).toBe(true);
  });

  it("detects dense hex/unicode escapes and computed dynamic require()", () => {
    const hex = analyzeObfuscationHardeningLine(
      'const s = "\\x72\\x65\\x71\\x75\\x69\\x72\\x65";',
      4,
    );
    expect(hex).toHaveLength(1);
    expect(hex[0].kind).toBe("hex-unicode-escape");
    expect(hex[0].cwe).toBe("CWE-506");

    const dynReq = analyzeObfuscationHardeningLine(
      "const mod = require(prefix + '/plugin');",
      8,
    );
    expect(dynReq).toHaveLength(1);
    expect(dynReq[0].kind).toBe("dynamic-require");
  });

  it("ignores static require() calls and comments", () => {
    expect(
      analyzeObfuscationHardeningLine("const fs = require('node:fs');", 1),
    ).toEqual([]);
    expect(
      analyzeObfuscationHardeningLine("// eval(atob(x))", 2),
    ).toEqual([]);
  });

  it("produces fingerprinted ScanFindings and integrates with runObfuscationSecurityRules", () => {
    const files = [
      {
        filename: "src/plugins/loader.ts",
        status: "modified" as const,
        additions: 1,
        deletions: 0,
        patch: [
          "@@ -5,1 +5,2 @@",
          " export function load(name: string) {",
          "+  return require('./impl/' + name);",
          " }",
        ].join("\n"),
      },
    ];

    const standalone = runObfuscationHardeningRules(files, {
      repositoryId: "repo-2693",
    });
    expect(standalone).toHaveLength(1);
    expect(standalone[0].fingerprint).toBeTruthy();

    const integrated = runObfuscationSecurityRules(files);
    expect(integrated.length).toBeGreaterThanOrEqual(1);
  });
});
