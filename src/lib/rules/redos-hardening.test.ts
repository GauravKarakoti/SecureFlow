import { describe, expect, it } from "vitest";
import { analyzeRedosHardening } from "./redos-hardening";

describe("redos-hardening (#2688)", () => {
  it("flags nested quantifiers, overlapping alternations, and unescaped dynamic RegExp", () => {
    const findings = analyzeRedosHardening([
      {
        filename: "src/utils/match.ts",
        patch: [
          "@@ -1,1 +1,4 @@",
          "+const r1 = /(a+)+$/;",
          "+const r2 = /^(a|aa)+$/;",
          "+const r3 = new RegExp(req.query.q);",
        ].join("\n"),
      },
    ]);

    expect(findings.map((f) => f.ruleId)).toEqual([
      "REDOS_NESTED_QUANTIFIER",
      "REDOS_OVERLAPPING_ALTERNATION",
      "REDOS_UNESCAPED_DYNAMIC_REGEXP",
    ]);
    expect(findings.every((f) => f.cwe === "CWE-1333")).toBe(true);
  });

  it("allows escaped dynamic RegExp and linear regexes", () => {
    const findings = analyzeRedosHardening([
      {
        filename: "src/utils/safe-match.ts",
        patch: [
          "@@ -1,1 +1,3 @@",
          "+const r1 = /^[a-z0-9-]+$/;",
          "+const r2 = new RegExp(escapeRegExp(input));",
        ].join("\n"),
      },
    ]);
    expect(findings).toEqual([]);
  });
});
