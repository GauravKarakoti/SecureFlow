import { describe, expect, it } from "vitest";
import { BUILT_IN_POLICIES } from "./built-in";
import {
  filterPolicies,
  normalizePolicyCategory,
  POLICY_CATEGORIES,
  resolvePolicyCategory,
} from "./categories";

describe("Policy categories and search filtering (#2719)", () => {
  it("classifies every built-in policy into a valid UI filter category", () => {
    const validIds = new Set(POLICY_CATEGORIES.map((c) => c.id));
    for (const policy of BUILT_IN_POLICIES) {
      const cat = resolvePolicyCategory(policy);
      expect(validIds.has(cat)).toBe(true);
      expect(cat).not.toBe("all");
    }

    expect(
      resolvePolicyCategory(
        BUILT_IN_POLICIES.find((p) => p.id === "enforce-parameterized-queries")!,
      ),
    ).toBe("injection");
    expect(
      resolvePolicyCategory(
        BUILT_IN_POLICIES.find((p) => p.id === "flag-long-lived-or-non-expiring-access-tokens")!,
      ),
    ).toBe("secrets");
    expect(
      resolvePolicyCategory(
        BUILT_IN_POLICIES.find((p) => p.id === "enforce-strict-cors-policies")!,
      ),
    ).toBe("config");
  });

  it("matches policy name and description case-insensitively", () => {
    const byName = filterPolicies(BUILT_IN_POLICIES, { query: "PARAMETERIZED" });
    expect(byName.map((p) => p.id)).toEqual(["enforce-parameterized-queries"]);

    const byDesc = filterPolicies(BUILT_IN_POLICIES, { query: "wildcards ('*')" });
    expect(byDesc.some((p) => p.id === "enforce-strict-cors-policies")).toBe(true);
  });

  it("combines category filters and search queries accurately", () => {
    const combined = filterPolicies(BUILT_IN_POLICIES, {
      category: "secrets",
      query: "pii",
    });
    expect(combined.map((p) => p.id)).toEqual(["prevent-pii-logging"]);

    const empty = filterPolicies(BUILT_IN_POLICIES, {
      category: "secrets",
      query: "reentrancy",
    });
    expect(empty).toEqual([]);
  });

  it("normalizes unknown categories back to all", () => {
    expect(normalizePolicyCategory("SECRETS")).toBe("secrets");
    expect(normalizePolicyCategory("unknown-topic")).toBe("all");
    expect(normalizePolicyCategory("")).toBe("all");
  });
});
