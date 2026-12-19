import { describe, it, expect } from "vitest";
import {
  OWASP_CATEGORY_IDS,
  OWASP_TOP_10_CATALOG,
  getCwesForOwaspCategory,
  getOwaspDefinition,
  getOwaspUrl,
  isValidOwaspCategory,
  normalizeOwaspCategory,
  resolveFindingCategories,
  resolveOwaspCategory,
} from "./owasp";

describe("OWASP Top 10 (2021) Taxonomy Engine (#2655)", () => {
  it("contains valid canonical entries and official URLs for A01:2021..A10:2021", () => {
    expect(OWASP_CATEGORY_IDS).toHaveLength(10);
    for (const id of OWASP_CATEGORY_IDS) {
      const def = OWASP_TOP_10_CATALOG[id];
      expect(isValidOwaspCategory(id)).toBe(true);
      expect(def.id).toBe(id);
      expect(def.url).toMatch(/^https:\/\/owasp\.org\/Top10\//);
      expect(getOwaspUrl(id)).toBe(def.url);
    }
  });

  it("normalizes variants and rejects none or unknown tokens", () => {
    expect(normalizeOwaspCategory("a03:2021")).toBe("A03:2021");
    expect(normalizeOwaspCategory("OWASP-A03")).toBe("A03:2021");
    expect(normalizeOwaspCategory("OWASP:A07:2021")).toBe("A07:2021");
    expect(normalizeOwaspCategory("A10:2021-Server-Side Request Forgery")).toBe("A10:2021");

    expect(normalizeOwaspCategory("none")).toBeNull();
    expect(normalizeOwaspCategory("")).toBeNull();
    expect(normalizeOwaspCategory("A99:2021")).toBeNull();
    expect(normalizeOwaspCategory("CWE-89")).toBeNull();
    expect(getOwaspDefinition("none")).toBeNull();
    expect(getOwaspUrl("invalid")).toBe("");
  });

  it("resolves OWASP category from direct value, tags, built-in policy, and CWE", () => {
    expect(resolveOwaspCategory({ owaspCategory: "A03:2021" })).toBe("A03:2021");
    expect(resolveOwaspCategory({ complianceTags: ["OWASP-A01", "SOC2"] })).toBe("A01:2021");
    expect(resolveOwaspCategory({ policyName: "Prevent PII Logging" })).toBe("A09:2021");
    expect(resolveOwaspCategory({ cwe: "CWE-918" })).toBe("A10:2021");
    expect(
      resolveOwaspCategory({ policyName: "Flag Under-Constrained ZK Circuit Signals" }),
    ).toBeUndefined();
  });

  it("resolves combined CWE and OWASP category metadata for findings", () => {
    expect(
      resolveFindingCategories({
        policyName: "Enforce Strict CORS Policies",
        type: "MISCONFIG",
      }),
    ).toEqual({
      cwe: "CWE-942",
      owaspCategory: "A05:2021",
    });

    expect(
      resolveFindingCategories({
        type: "VULNERABILITY",
        explanation: "Potential SQL injection vulnerability in raw query",
      }),
    ).toEqual({
      cwe: "CWE-89",
      owaspCategory: "A03:2021",
    });

    expect(getCwesForOwaspCategory("A03:2021")).toContain("CWE-89");
  });
});
