import path from "node:path";
import { describe, expect, it } from "vitest";
import { auditRuleRegexes, auditSourceForUnsafeRegexes } from "./audit-rule-regexes";

describe("Safe-Regex Rule Linter (#2925)", () => {
  it("flags catastrophic nested quantifiers, overlapping alternations, and adjacent overlapping repetitions", () => {
    const dangerousSource = `
      export const NESTED = /(a+)+$/;
      export const ALT = /(foo|foobar)+/;
      export const OVERLAP = /\\s+.*danger/;
      export const CTOR = new RegExp("(\\\\w*)*$");
    `;

    const result = auditSourceForUnsafeRegexes("src/lib/rules/fake-rule.ts", dangerousSource);
    expect(result.patternsScanned).toBe(4);
    expect(result.issues).toHaveLength(4);
    expect(result.issues.map((i) => i.reason)).toEqual([
      "nested_quantifier",
      "overlapping_alternation",
      "overlapping_repetition",
      "nested_quantifier",
    ]);
  });

  it("ignores comments and passes safe linear regexes", () => {
    const safeSource = `
      // /(a+)+$/ inside comment must be ignored
      export const EXACT = /^[a-z0-9_-]+$/;
      export const PREFIX = /^Bearer\\s+[A-Za-z0-9._-]+$/;
    `;

    const result = auditSourceForUnsafeRegexes("src/lib/rules/safe-rule.ts", safeSource);
    expect(result.patternsScanned).toBe(2);
    expect(result.issues).toEqual([]);
  });

  it("passes across all production deterministic rule files with zero catastrophic patterns", () => {
    const repoRoot = path.resolve(__dirname, "..");
    const summary = auditRuleRegexes(repoRoot);
    expect(summary.filesScanned).toBeGreaterThanOrEqual(20);
    expect(summary.patternsScanned).toBeGreaterThan(500);
    expect(summary.issues).toEqual([]);
  });
});
