import { describe, it, expect } from "vitest";
import { BUILT_IN_POLICIES, resolvePolicyGuidance, resolvePolicyTaxonomy } from "./built-in";
import { CWE_CATALOG, getCweUrl, isValidCwe } from "@/lib/cwe";
import { getOwaspUrl, isValidOwaspCategory } from "@/lib/owasp";

describe("Built-in Policy CWE & OWASP Taxonomy Mappings (#2655)", () => {
  it("gives every built-in policy a valid CWE identifier or explicit 'none'", () => {
    expect(BUILT_IN_POLICIES.length).toBe(24);
    for (const policy of BUILT_IN_POLICIES) {
      expect(typeof policy.cwe).toBe("string");
      if (policy.cwe !== "none") {
        expect(isValidCwe(policy.cwe)).toBe(true);
        expect(policy.cwe in CWE_CATALOG).toBe(true);
        expect(getCweUrl(policy.cwe)).toMatch(
          /^https:\/\/cwe\.mitre\.org\/data\/definitions\/\d+\.html$/,
        );
      }
    }
  });

  it("gives every built-in policy a valid OWASP Top 10 (2021) ID or explicit 'none'", () => {
    for (const policy of BUILT_IN_POLICIES) {
      expect(typeof policy.owasp).toBe("string");
      if (policy.owasp !== "none") {
        expect(isValidOwaspCategory(policy.owasp)).toBe(true);
        expect(getOwaspUrl(policy.owasp)).toMatch(/^https:\/\/owasp\.org\/Top10\//);
      }
    }
  });

  it("resolves taxonomy metadata by policy name and omits explicit 'none' fields", () => {
    expect(resolvePolicyTaxonomy({ policyName: "Enforce Parameterized Queries" })).toEqual({
      policyName: "Enforce Parameterized Queries",
      cwe: "CWE-89",
      owasp: "A03:2021",
    });

    expect(
      resolvePolicyTaxonomy({ policyName: "Flag Under-Constrained ZK Circuit Signals" }),
    ).toEqual({
      policyName: "Flag Under-Constrained ZK Circuit Signals",
    });

    const guidance = resolvePolicyGuidance({ type: "SQL_INJECTION" });
    expect(guidance.cwe).toBe("CWE-89");
    expect(guidance.owasp).toBe("A03:2021");
  });
});
