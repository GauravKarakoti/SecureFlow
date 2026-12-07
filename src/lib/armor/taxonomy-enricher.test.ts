import { describe, expect, it } from "vitest";
import { enrichCweTaxonomy, normalizeCweIds } from "./taxonomy-enricher";

describe("taxonomy-enricher (#2517)", () => {
  it("maps CWE IDs to OWASP Top 10 (2021), MITRE ATT&CK, and priority weights", () => {
    const sqli = enrichCweTaxonomy("CWE-89");
    expect(sqli.cwe).toBe("CWE-89");
    expect(sqli.owaspTop10).toBe("A03:2021-Injection");
    expect(sqli.mitreAttack[0]?.techniqueId).toBe("T1190");
    expect(sqli.priorityWeight).toBe(95);
    expect(sqli.complianceTags).toContain("OWASP-A03");
  });

  it("merges multi-CWE inputs and falls back deterministically for unknown CWEs", () => {
    expect(normalizeCweIds("cwe-798, CWE-89, cwe-798")).toEqual(["CWE-798", "CWE-89"]);

    const multi = enrichCweTaxonomy("CWE-327, CWE-798");
    expect(multi.priorityWeight).toBe(92);
    expect(multi.complianceTags).toContain("ISO-A.8.24");
    expect(multi.complianceTags).toContain("OWASP-A07");

    expect(enrichCweTaxonomy("CWE-99999")).toEqual({
      cwe: "CWE-99999",
      owaspTop10: "A00:2021-Uncategorized",
      mitreAttack: [],
      priorityWeight: 40,
      complianceTags: ["CWE-99999"],
    });
    expect(enrichCweTaxonomy(undefined).priorityWeight).toBe(25);
  });
});
