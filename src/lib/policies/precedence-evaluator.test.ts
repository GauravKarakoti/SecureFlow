import { describe, expect, it } from "vitest";
import {
  compareScopedPolicyRules,
  detectAndResolvePolicyConflicts,
  evaluatePolicyPrecedence,
} from "./conflict-resolver";

describe("precedence-evaluator (#2761)", () => {
  it("prioritizes more specific scopes (path > branch > repo > org)", () => {
    const decision = evaluatePolicyPrecedence([
      { id: "org-block", scope: "org", action: "block" },
      { id: "branch-warn", scope: "branch", action: "warn" },
      { id: "path-allow", scope: "path", action: "allow" },
      { id: "repo-block", scope: "repo", action: "block" },
    ]);

    expect(decision).not.toBeNull();
    expect(decision?.winningRule.id).toBe("path-allow");
    expect(decision?.effectiveAction).toBe("allow");
    expect(decision?.resolutionTier).toBe("scope_specificity");
    expect(decision?.overriddenRules.map((r) => r.id)).toEqual([
      "branch-warn",
      "repo-block",
      "org-block",
    ]);
  });

  it("enforces fail-closed action precedence (block > warn > allow) on equal scope", () => {
    const decision = evaluatePolicyPrecedence([
      { id: "repo-allow", scope: "repo", action: "allow" },
      { id: "repo-warn", scope: "repo", action: "warn" },
      { id: "repo-block", scope: "repo", action: "block" },
    ]);

    expect(decision?.winningRule.id).toBe("repo-block");
    expect(decision?.effectiveAction).toBe("block");
    expect(decision?.resolutionTier).toBe("fail_closed_action");
  });

  it("handles empty rules and lexical tie-breaking deterministically", () => {
    expect(evaluatePolicyPrecedence([])).toBeNull();

    const tied = evaluatePolicyPrecedence([
      { id: "rule-b", scope: "org", action: "warn" },
      { id: "rule-a", scope: "org", action: "warn" },
    ]);
    expect(tied?.winningRule.id).toBe("rule-a");
    expect(tied?.resolutionTier).toBe("lexical_id");
    expect(
      compareScopedPolicyRules(
        { id: "rule-a", scope: "org", action: "warn" },
        { id: "rule-b", scope: "org", action: "warn" },
      ),
    ).toBeLessThan(0);

    const report = detectAndResolvePolicyConflicts([
      { id: "r-org", name: "Repo Block", action: "BLOCK", severity: "HIGH" },
      {
        id: "r-path",
        name: "Path Allow",
        action: "IGNORE",
        severity: "HIGH",
        pathGlob: "src/legacy/**",
      },
    ]);
    expect(report.precedenceSummary?.winningRule.id).toBe("r-path");
  });
});
