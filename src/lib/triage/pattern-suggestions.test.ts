import { describe, expect, it } from "vitest";
import { evaluateSuppressionRules } from "@/lib/suppression-rules/matcher";
import {
  buildConfirmedRulePlan,
  computeDismissalSimilaritySignature,
  DEFAULT_PATTERN_SUGGESTION_THRESHOLD,
  derivePathPattern,
  normalizeCodeShape,
  suggestDismissalPatternRules,
  type DismissedFindingSample,
} from "./pattern-suggestions";

function makeDismissal(overrides: Partial<DismissedFindingSample> = {}): DismissedFindingSample {
  return {
    repositoryId: "repo-1",
    fingerprint: `fp-${Math.random().toString(36).slice(2, 8)}`,
    status: "DISMISSED",
    dismissalReason: "FALSE_POSITIVE",
    dismissedAt: "2026-12-20T10:00:00.000Z",
    type: "Secret",
    severity: "MEDIUM",
    ruleId: "SEC_TEST_SECRET",
    fileLocation: "tests/auth/login.test.ts",
    codeSnippet: 'const fakeApiKey = "test_secret_12345";',
    ...overrides,
  };
}

describe("Dismissal similarity signature & pattern suggestions (#3264)", () => {
  it("computes identical signatures across renamed variables, different literals, and sibling test files", () => {
    const s1 = computeDismissalSimilaritySignature(
      makeDismissal({
        fileLocation: "tests/auth/login.test.ts",
        codeSnippet: 'const fakeApiKey = "test_secret_111"; // mock comment',
      }),
    );
    const s2 = computeDismissalSimilaritySignature(
      makeDismissal({
        fileLocation: "tests/billing/stripe.test.ts",
        codeSnippet: 'const dummyToken = "test_secret_999";',
      }),
    );

    expect(s1.signature).toBe(s2.signature);
    expect(s1.ruleKey).toBe("SEC_TEST_SECRET");
    expect(s1.codeShape).toBe("const <VAR> = <STR>");
    expect(s1.pathPattern).toBe("tests/**/*.test.ts");
  });

  it("separates signatures across distinct rules, code shapes, and non-matching directories", () => {
    const base = computeDismissalSimilaritySignature(makeDismissal());
    const diffRule = computeDismissalSimilaritySignature(
      makeDismissal({ ruleId: "SEC_DIFFERENT_RULE" }),
    );
    const diffShape = computeDismissalSimilaritySignature(
      makeDismissal({ codeSnippet: "exec(req.body.cmd)" }),
    );
    const diffPath = computeDismissalSimilaritySignature(
      makeDismissal({ fileLocation: "src/app/api/orders/route.ts" }),
    );

    expect(diffRule.signature).not.toBe(base.signature);
    expect(diffShape.signature).not.toBe(base.signature);
    expect(diffPath.signature).not.toBe(base.signature);
  });

  it("normalizes code shapes and avoids overly broad catch-all path patterns", () => {
    expect(normalizeCodeShape("const a = `hello ${user}`;\n// ignore\n")).toBe(
      "const <VAR> = <STR>",
    );
    expect(derivePathPattern("config.json")).toBe("config.json");
    expect(derivePathPattern("src/services/payments/charge.ts")).toBe("src/services/**/*.ts");
    expect(derivePathPattern("fixtures/users/seed.json")).toBe("fixtures/**/*.json");
  });

  it("surfaces suggestions only after reaching the configured threshold", () => {
    const samples = [
      makeDismissal({ fingerprint: "fp-1", fileLocation: "tests/a/one.test.ts" }),
      makeDismissal({ fingerprint: "fp-2", fileLocation: "tests/b/two.test.ts" }),
      makeDismissal({ fingerprint: "fp-3", fileLocation: "tests/c/three.test.ts" }),
    ];

    expect(suggestDismissalPatternRules({ dismissals: samples.slice(0, 2) })).toEqual([]);

    const customTwo = suggestDismissalPatternRules({
      dismissals: samples.slice(0, 2),
      threshold: 2,
    });
    expect(customTwo).toHaveLength(1);
    expect(customTwo[0]!.dismissalCount).toBe(2);

    const defaultThree = suggestDismissalPatternRules({
      dismissals: samples,
      threshold: DEFAULT_PATTERN_SUGGESTION_THRESHOLD,
    });
    expect(defaultThree).toHaveLength(1);
    expect(defaultThree[0]!.dismissalCount).toBe(3);
    expect(defaultThree[0]!.suggestedScope).toBe("SELECTED");
  });

  it("suppresses suggestions when the signature has been rejected or already has an active rule", () => {
    const samples = [
      makeDismissal({ fingerprint: "fp-1" }),
      makeDismissal({ fingerprint: "fp-2" }),
      makeDismissal({ fingerprint: "fp-3" }),
    ];
    const sig = computeDismissalSimilaritySignature(samples[0]!).signature;

    const afterReject = suggestDismissalPatternRules({
      dismissals: samples,
      rejectedSignatures: new Set([sig]),
    });
    expect(afterReject).toEqual([]);

    const afterApplied = suggestDismissalPatternRules({
      dismissals: samples,
      existingRules: [
        {
          id: "rule-1",
          scope: "SELECTED",
          repositoryIds: ["repo-1"],
          matchPolicy: "SEC_TEST_SECRET",
          pathGlob: "tests/**/*.test.ts",
          reason: `Confirmed [pattern-sig:${sig}]`,
          expiresAt: new Date(Date.now() + 86_400_000),
        },
      ],
    });
    expect(afterApplied).toEqual([]);
  });

  it("enforces strict scope, wildcard, reason, and TTL bounds on maintainer confirmation", () => {
    const now = new Date("2026-12-29T12:00:00.000Z");

    const wildcardRejected = buildConfirmedRulePlan({
      signature: "dpsig_0123456789abcdef",
      ruleKey: "SEC_TEST_SECRET",
      matchCategory: "SECRET",
      matchPolicy: "SEC_TEST_SECRET",
      pathGlob: "**/*",
      mode: "SUPPRESS",
      scope: "ALL",
      repositoryIds: [],
      highestSeverity: "HIGH",
      reason: "Confirmed repeated test false positive",
      ttlDays: 30,
      now,
    });
    expect(wildcardRejected.ok).toBe(false);

    const emptySelectedRejected = buildConfirmedRulePlan({
      signature: "dpsig_0123456789abcdef",
      ruleKey: "SEC_TEST_SECRET",
      matchCategory: "SECRET",
      matchPolicy: "SEC_TEST_SECRET",
      pathGlob: "tests/**/*.test.ts",
      mode: "SUPPRESS",
      scope: "SELECTED",
      repositoryIds: [],
      highestSeverity: "MEDIUM",
      reason: "Confirmed repeated test false positive",
      ttlDays: 30,
      now,
    });
    expect(emptySelectedRejected.ok).toBe(false);

    const excessiveCriticalTtlRejected = buildConfirmedRulePlan({
      signature: "dpsig_0123456789abcdef",
      ruleKey: "SEC_TEST_SECRET",
      matchCategory: "SECRET",
      matchPolicy: "SEC_TEST_SECRET",
      pathGlob: "tests/**/*.test.ts",
      mode: "SUPPRESS",
      scope: "SELECTED",
      repositoryIds: ["repo-1"],
      highestSeverity: "CRITICAL",
      reason: "Confirmed repeated test false positive",
      ttlDays: 120,
      now,
    });
    expect(excessiveCriticalTtlRejected.ok).toBe(false);

    const downgradeConfirmed = buildConfirmedRulePlan({
      signature: "dpsig_0123456789abcdef",
      ruleKey: "SEC_TEST_SECRET",
      matchCategory: "SECRET",
      matchPolicy: "SEC_TEST_SECRET",
      pathGlob: "tests/**/*.test.ts",
      mode: "DOWNGRADE",
      targetSeverity: "LOW",
      scope: "SELECTED",
      repositoryIds: ["repo-1"],
      highestSeverity: "HIGH",
      reason: "Fixtures contain synthetic non-live credentials",
      ttlDays: 60,
      now,
    });

    expect(downgradeConfirmed.ok).toBe(true);
    expect(downgradeConfirmed.ruleData?.repositoryIds).toEqual(["repo-1"]);

    // Verify confirmed downgrade rule alters finding severity during suppression evaluation without hiding it
    const evalRes = evaluateSuppressionRules(
      [
        {
          type: "Secret",
          severity: "HIGH",
          fileLocation: "tests/auth/login.test.ts",
          policyName: "SEC_TEST_SECRET",
          fingerprint: "fp-live",
        },
      ],
      [
        {
          id: "rule-downgrade-1",
          name: downgradeConfirmed.ruleData!.name,
          description: downgradeConfirmed.ruleData!.description,
          scope: downgradeConfirmed.ruleData!.scope,
          repositoryIds: downgradeConfirmed.ruleData!.repositoryIds,
          matchCategory: downgradeConfirmed.ruleData!.matchCategory,
          matchPolicy: downgradeConfirmed.ruleData!.matchPolicy,
          pathGlob: downgradeConfirmed.ruleData!.pathGlob,
          reason: downgradeConfirmed.ruleData!.reason,
          expiresAt: downgradeConfirmed.ruleData!.expiresAt,
        },
      ],
      "repo-1",
      now,
    );

    expect(evalRes.suppressedCount).toBe(0);
    expect(evalRes.activeFindings).toHaveLength(1);
    expect(evalRes.activeFindings[0]?.severity).toBe("LOW");
    expect(evalRes.ruleMatches).toHaveLength(1);
  });
});
