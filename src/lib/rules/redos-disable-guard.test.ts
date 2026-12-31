import { describe, expect, it } from "vitest";
import { compileRegexWithComplexityGuard } from "./rule-guard";
import { auditProtectedRuleDisableDirectives } from "./disable-resolver";

describe("redos-disable-guard", () => {
  it("statically rejects catastrophic ReDoS patterns before compiling RegExp", () => {
    const bad = compileRegexWithComplexityGuard("(a+)+$", "g");
    expect(bad.compiled).toBe(false);
    expect(bad.regex).toBeNull();
    expect(bad.complexity.reason).toBe("NESTED_QUANTIFIER_REDOS_RISK");

    const good = compileRegexWithComplexityGuard("^SEC_[A-Z0-9_]{3,32}$", "");
    expect(good.compiled).toBe(true);
    expect(good.regex?.test("SEC_SQLI_01")).toBe(true);
  });

  it("blocks wildcard and unjustified critical rule disables via disable-resolver", () => {
    const now = 1_700_000_000_000;
    const report = auditProtectedRuleDisableDirectives(
      [
        { ruleId: "*" },
        { ruleId: "SEC_SQLI", reason: "short" },
        {
          ruleId: "SEC_SQLI",
          reason: "Reviewed false positive in test fixture",
          expiresAtMs: now + 60_000,
        },
        { ruleId: "INFO_STYLE" },
      ],
      ["SEC_SQLI"],
      { requireReason: true, nowMs: now },
    );

    expect(report.blockedDirectives.map((b) => b.code)).toEqual([
      "WILDCARD_DISABLE_BLOCKED",
      "CRITICAL_DISABLE_MISSING_REASON",
    ]);
    expect(report.allowedDirectives.map((d) => d.ruleId)).toEqual(["SEC_SQLI", "INFO_STYLE"]);
  });
});
