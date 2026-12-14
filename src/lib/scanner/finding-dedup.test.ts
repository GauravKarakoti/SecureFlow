import { describe, expect, it } from "vitest";
import {
  computeCrossCommitKey,
  deduplicateFindings,
  extractCanonicalCwe,
  normalizeFindingPath,
  normalizeFindingSnippet,
} from "./finding-dedup";
import type { EnrichedScanFinding } from "./scan-persistence";

function makeFinding(overrides: Partial<EnrichedScanFinding> = {}): EnrichedScanFinding {
  return {
    type: "Vulnerability",
    severity: "MEDIUM",
    title: "SQL Injection",
    description: "Unsanitized SQL query",
    fileLocation: "./src/db/users.ts:42",
    codeSnippet: "db.query(`SELECT * FROM users WHERE id = ${id}`);",
    cwe: "CWE-89",
    confidence: "MEDIUM",
    confidenceScore: 0.65,
    ...overrides,
  };
}

describe("finding-dedup (#2439)", () => {
  it("normalizes paths and snippets across line shifts and whitespace", () => {
    expect(normalizeFindingPath("./src\\db\\users.ts:42-45")).toBe("src/db/users.ts");
    expect(normalizeFindingPath("/src//db/users.ts:10")).toBe("src/db/users.ts");
    expect(normalizeFindingSnippet("  db.query(a,\r\n   b)  ")).toBe("db.query(a, b)");

    const a = makeFinding({
      fileLocation: "./src/db/users.ts:42",
      codeSnippet: "db.query(  x\n )",
    });
    const b = makeFinding({ fileLocation: "src\\db\\users.ts:99", codeSnippet: "db.query( x )" });
    expect(computeCrossCommitKey(a, "repo-1")).toBe(computeCrossCommitKey(b, "repo-1"));
  });

  it("merges duplicates retaining highest severity, confidence, and unioned tags", () => {
    const low = makeFinding({
      severity: "LOW",
      confidenceScore: 0.4,
      complianceTags: ["SOC2-CC6"],
      note: "sarif",
    });
    const high = makeFinding({
      severity: "CRITICAL",
      confidenceScore: 0.95,
      fileLocation: "src/db/users.ts:75",
      codeSnippet: "db.query(`SELECT * FROM users WHERE id = ${id}`);  ",
      complianceTags: ["PCI-6.2", "SOC2-CC6"],
      remediation: "Use parameterized queries",
    });
    const distinct = makeFinding({
      cwe: "CWE-79",
      title: "XSS",
      fileLocation: "src/ui/card.tsx:12",
      codeSnippet: "dangerouslySetInnerHTML={{ __html: bio }}",
    });

    const result = deduplicateFindings([low, high, distinct], { repositoryId: "repo-1" });
    expect(result.findings).toHaveLength(2);
    expect(result.telemetry).toEqual({
      inputCount: 3,
      outputCount: 2,
      collapsedCount: 1,
      groupsMerged: 1,
    });
    expect(result.findings[0]?.severity).toBe("CRITICAL");
    expect(result.findings[0]?.confidenceScore).toBe(0.95);
    expect(result.findings[0]?.remediation).toBe("Use parameterized queries");
    expect(result.findings[0]?.complianceTags).toEqual(["SOC2-CC6", "PCI-6.2"]);
  });

  it("handles empty input deterministically", () => {
    const res = deduplicateFindings([]);
    expect(res.findings).toEqual([]);
    expect(res.telemetry).toEqual({
      inputCount: 0,
      outputCount: 0,
      collapsedCount: 0,
      groupsMerged: 0,
    });
  });

  it("handles null/undefined paths, snippets, CWE fallbacks, and cross-repo key isolation", () => {
    expect(normalizeFindingPath(null)).toBe("");
    expect(normalizeFindingPath(undefined)).toBe("");
    expect(normalizeFindingSnippet(null)).toBe("");
    expect(normalizeFindingSnippet(undefined)).toBe("");

    expect(extractCanonicalCwe({ cwe: "cwe-79" })).toBe("CWE-79");
    expect(
      extractCanonicalCwe({
        title: "Unrelated style nit",
        description: "Rename foo",
        type: "Style",
      }),
    ).toBe("");

    // Falls back to typeKey and title when CWE is unavailable, and isolates by repositoryId
    const typeOnlyA = makeFinding({ cwe: "", type: " Secret ", title: "Token" });
    const typeOnlyB = makeFinding({ cwe: "", type: "SECRET", title: "Other" });
    expect(computeCrossCommitKey(typeOnlyA, "repo-1")).toBe(
      computeCrossCommitKey(typeOnlyB, "repo-1"),
    );
    expect(computeCrossCommitKey(typeOnlyA, "repo-1")).not.toBe(
      computeCrossCommitKey(typeOnlyA, "repo-2"),
    );

    const titleOnlyA = makeFinding({ cwe: "", type: "", title: " Custom Alert " });
    const titleOnlyB = makeFinding({ cwe: "", type: "", title: "custom alert" });
    expect(computeCrossCommitKey(titleOnlyA)).toBe(computeCrossCommitKey(titleOnlyB));
  });

  it("breaks equal-severity ties by confidence tier/score and merges distinct vs identical notes", () => {
    const lowConf = makeFinding({
      severity: "HIGH",
      confidenceScore: Number.NaN,
      confidence: "LOW",
      fingerprint: "fp-primary",
      note: "first-note",
      explanation: undefined,
    });
    const highConf = makeFinding({
      severity: "HIGH",
      confidenceScore: undefined,
      confidence: "HIGH",
      fingerprint: "fp-secondary",
      note: "second-note",
      explanation: "Explained by secondary",
    });

    const merged = deduplicateFindings([lowConf, highConf]);
    expect(merged.findings).toHaveLength(1);
    expect(merged.telemetry.groupsMerged).toBe(1);
    expect(merged.findings[0]?.confidence).toBe("HIGH");
    expect(merged.findings[0]?.confidenceScore).toBe(0.9);
    expect(merged.findings[0]?.fingerprint).toBe("fp-primary");
    expect(merged.findings[0]?.explanation).toBe("Explained by secondary");
    expect(merged.findings[0]?.note).toBe("second-note; first-note");

    // Identical notes are not duplicated
    const sameA = makeFinding({ note: "same" });
    const sameB = makeFinding({ note: "same" });
    const dedupSame = deduplicateFindings([sameA, sameB]);
    expect(dedupSame.findings[0]?.note).toBe("same");
  });

  it("resolves canonical CWE from description/title fallback and preserves winner when primary is higher", () => {
    const resolvedCwe = extractCanonicalCwe({
      cwe: null,
      title: "Cross-Site Scripting",
      description: "Reflected XSS in query output",
      type: "Vulnerability",
    });
    expect(resolvedCwe).toMatch(/^CWE-\d+$/);

    const primaryHigh = makeFinding({
      severity: "CRITICAL",
      cwe: undefined,
      title: "Cross-Site Scripting",
      description: "Reflected XSS in query output",
      confidenceScore: undefined,
      confidence: "LOW",
      remediation: undefined,
      explanation: "Keep primary explanation",
      complianceTags: undefined,
    });
    const secondaryLow = makeFinding({
      severity: "MEDIUM",
      cwe: resolvedCwe,
      title: "Cross-Site Scripting",
      description: "Reflected XSS in query output",
      confidenceScore: 0.2,
      remediation: "Use prepared statements",
      explanation: "Do not overwrite primary",
      complianceTags: undefined,
    });

    const out = deduplicateFindings([primaryHigh, secondaryLow]);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]?.severity).toBe("CRITICAL");
    expect(out.findings[0]?.cwe).toBe(resolvedCwe);
    expect(out.findings[0]?.explanation).toBe("Keep primary explanation");
    expect(out.findings[0]?.remediation).toBe("Use prepared statements");
    expect(out.findings[0]?.confidenceScore).toBe(0.3);
    expect(out.findings[0]?.complianceTags).toBeUndefined();
  });
});
