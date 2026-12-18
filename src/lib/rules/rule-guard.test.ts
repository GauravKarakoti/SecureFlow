import { describe, expect, it, vi } from "vitest";
import {
  evaluateRegexWithGuard,
  runDeterministicRulesWithGuard,
  runSingleRuleWithGuard,
} from "./rule-guard";

describe("Deterministic Rule ReDoS & Timeout Guard (#2925)", () => {
  it("evaluates safe regexes quickly without spinning up a worker thread", async () => {
    const res = await evaluateRegexWithGuard("^[a-z0-9_-]+$", "", "valid-token_123", {
      timeoutMs: 100,
    });
    expect(res.matched).toBe(true);
    expect(res.timedOut).toBe(false);
    expect(res.usedWorker).toBe(false);
  });

  it("isolates catastrophic regexes in a worker thread, terminates on timeout, and leaves event loop responsive", async () => {
    const adversarial = "a".repeat(38) + "!";
    const res = await evaluateRegexWithGuard("(a+)+$", "", adversarial, {
      timeoutMs: 60,
    });

    expect(res.timedOut).toBe(true);
    expect(res.matched).toBe(false);
    expect(res.usedWorker).toBe(true);
    expect(res.elapsedMs).toBeLessThan(1500);
    expect(res.error).toContain("exceeded 60ms budget");
  });

  it("skips and reports a rule that exceeds its time budget while allowing remaining rules to finish", async () => {
    const onRuleSkipped = vi.fn();

    const suite = await runDeterministicRulesWithGuard(
      [
        {
          ruleName: "fast-rule-before",
          run: () => [{ id: "f1", rule: "fast-rule-before" }],
        },
        {
          ruleName: "slow-catastrophic-rule",
          run: async () => {
            const workerOutcome = await evaluateRegexWithGuard("(a+)+$", "", "a".repeat(38) + "!", {
              timeoutMs: 40,
            });
            if (workerOutcome.timedOut) {
              await new Promise((r) => setTimeout(r, 80));
            }
            return [{ id: "should-not-emit", rule: "slow-catastrophic-rule" }];
          },
        },
        {
          ruleName: "fast-rule-after",
          run: () => [{ id: "f2", rule: "fast-rule-after" }],
        },
      ],
      { budgetMs: 50, onRuleSkipped },
    );

    expect(suite.findings).toEqual([
      { id: "f1", rule: "fast-rule-before" },
      { id: "f2", rule: "fast-rule-after" },
    ]);
    expect(suite.skippedRules).toHaveLength(1);
    expect(suite.skippedRules[0]).toMatchObject({
      ruleName: "slow-catastrophic-rule",
      reason: "timeout",
      budgetMs: 50,
    });
    expect(onRuleSkipped).toHaveBeenCalledTimes(1);
    expect(suite.timings["fast-rule-before"]).toBeLessThan(50);
    expect(suite.timings["fast-rule-after"]).toBeLessThan(50);
  });

  it("skips and reports a rule that throws unexpectedly without aborting the suite", async () => {
    const outcome = await runSingleRuleWithGuard(
      {
        ruleName: "broken-rule",
        run: () => {
          throw new Error("Simulated regex failure");
        },
      },
      100,
    );

    expect(outcome.findings).toEqual([]);
    expect(outcome.skipped).toMatchObject({
      ruleName: "broken-rule",
      reason: "error",
    });
    expect(outcome.skipped?.detail).toContain("Simulated regex failure");
  });
});
