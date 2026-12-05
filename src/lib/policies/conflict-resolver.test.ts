import { describe, expect, it } from "vitest";
import {
  detectAndResolvePolicyConflicts,
  pathSpecificityScore,
  type PolicyRuleDescriptor,
} from "./conflict-resolver";

describe("conflict-resolver (#2440)", () => {
  it("scores path specificity deterministically", () => {
    expect(pathSpecificityScore(undefined)).toBe(0);
    expect(pathSpecificityScore("**/*")).toBe(0);
    expect(pathSpecificityScore("src/*")).toBe(1);
    expect(pathSpecificityScore("src/api/*.ts")).toBe(2);
    expect(pathSpecificityScore("src/api/auth/login.ts")).toBe(3);
  });

  it("detects BLOCK vs IGNORE conflict and resolves by specificity", () => {
    const rules: PolicyRuleDescriptor[] = [
      {
        id: "repo-ignore",
        name: "Ignore CWE-79 repo-wide",
        action: "IGNORE",
        severity: "LOW",
        cwe: "CWE-79",
        pathGlob: "**/*",
      },
      {
        id: "auth-block",
        name: "Block CWE-79 in auth",
        action: "BLOCK",
        severity: "HIGH",
        cwe: "CWE-79",
        pathGlob: "src/auth/*.ts",
      },
    ];

    const report = detectAndResolvePolicyConflicts(rules);
    expect(report.hasConflicts).toBe(true);
    expect(report.conflicts).toHaveLength(1);
    expect(report.conflicts[0]).toMatchObject({
      ruleAId: "repo-ignore",
      ruleBId: "auth-block",
      winningRuleId: "auth-block",
      losingRuleId: "repo-ignore",
      resolutionRule: "SPECIFICITY",
    });
    expect(report.resolvedOrder.map((r) => r.id)).toEqual(["auth-block", "repo-ignore"]);
  });

  it("does not flag disjoint CWEs or disabled rules as conflicts", () => {
    const report = detectAndResolvePolicyConflicts([
      {
        id: "r1",
        name: "SQLi",
        action: "BLOCK",
        severity: "CRITICAL",
        cwe: "CWE-89",
      },
      {
        id: "r2",
        name: "XSS",
        action: "IGNORE",
        severity: "LOW",
        cwe: "CWE-79",
      },
      {
        id: "r3",
        name: "Disabled SQLi",
        action: "IGNORE",
        severity: "LOW",
        cwe: "CWE-89",
        enabled: false,
      },
    ]);
    expect(report.hasConflicts).toBe(false);
    expect(report.conflicts).toEqual([]);
  });
});
