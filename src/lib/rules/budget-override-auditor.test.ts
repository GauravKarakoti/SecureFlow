import { describe, expect, it } from "vitest";
import {
  auditRuleDisableConflicts,
  evaluateRuleExecutionBudget,
} from "./budget-override-auditor";
import { runDeterministicRulesWithGuard } from "./rule-guard";
import { auditRuleConfigOverrides } from "./disable-resolver";

describe("budget-override-auditor", () => {
  it("tracks per-rule soft/hard budgets and wires budgetTelemetry into runDeterministicRulesWithGuard", async () => {
    const budget = evaluateRuleExecutionBudget(
      { "fast-rule": 15, "slow-rule": 400, "very-slow": 2000 },
      { softRuleMs: 250, hardRuleMs: 1500, cumulativeBudgetMs: 2000 },
    );

    expect(budget.slowRules.map((r) => r.ruleName)).toEqual(["slow-rule"]);
    expect(budget.hardBreachRules.map((r) => r.ruleName)).toEqual(["very-slow"]);
    expect(budget.cumulativeBudgetBreached).toBe(true);

    const suite = await runDeterministicRulesWithGuard([
      { ruleName: "rule-a", run: () => ["finding-1"] },
    ]);
    expect(suite.findings).toEqual(["finding-1"]);
    expect(suite.budgetTelemetry).toBeDefined();
    expect(suite.budgetTelemetry?.cumulativeBudgetBreached).toBe(false);
  });

  it("detects contradictory enable/disable overrides and unknown rule IDs via disable-resolver", () => {
    const audit = auditRuleConfigOverrides({
      enabledRuleIds: ["SEC_SSRF", "BOGUS_RULE"],
      disabledRuleIds: ["sec_ssrf"],
      knownRuleIds: ["SEC_SSRF", "SEC_XSS"],
    });

    expect(audit.clean).toBe(false);
    expect(audit.contradictoryIds).toEqual(["SEC_SSRF"]);
    expect(audit.unknownIds).toEqual(["BOGUS_RULE"]);

    const clean = auditRuleDisableConflicts({
      disabledRuleIds: ["SEC_XSS"],
      knownRuleIds: new Set(["SEC_SSRF", "SEC_XSS"]),
    });
    expect(clean.clean).toBe(true);
  });
});
