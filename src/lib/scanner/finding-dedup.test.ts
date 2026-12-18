import { describe, expect, it } from "vitest";
import {
  classifyFindingSource,
  computeCrossCommitKey,
  deduplicateFindings,
  extractLineSpan,
  lineIntervalDistance,
  mergeNearDuplicateFindings,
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
    expect(res.mergeDecisions).toEqual([]);
  });

  describe("Near-duplicate deterministic/model merging (#2926)", () => {
    it("clusters deterministic and model findings with same CWE, file, and nearby lines, keeping deterministic primary and attaching model explanation", () => {
      const modelFinding = makeFinding({
        type: "Open Redirect",
        severity: "CRITICAL",
        title: "Redirect to external target",
        description: "User-controlled query string passed into HTTP redirect",
        explanation:
          "Attacker can supply an untrusted destination via req.query.next to perform phishing.",
        fileLocation: "src/routes/auth.ts",
        lineStart: 12,
        lineEnd: 13,
        codeSnippet: "const next = req.query.next;\nreturn res.redirect(next);",
        cwe: "CWE-601",
        confidence: "HIGH",
        confidenceScore: 0.92,
        matchedSignatures: ["SIG-ZDAY-001"], // dynamic zero-day signature must still classify as model
      });

      const deterministicFinding = makeFinding({
        type: "Open Redirect",
        severity: "HIGH",
        title: undefined,
        description: "[SEC_OPEN_REDIRECT] (CWE-601) Open Redirect detected on res.redirect(next).",
        fileLocation: "./src\\routes\\auth.ts",
        lineStart: 14,
        lineEnd: 14,
        codeSnippet: "res.redirect(next);",
        cwe: "CWE-601",
        confidence: "HIGH",
        confidenceReason: "Deterministic Open Redirect rule: SEC_OPEN_REDIRECT",
        matchedSignatures: ["SEC_OPEN_REDIRECT"],
        remediation: "Validate target starts with '/' and not '//'.",
      });

      // Model finding appears first in array — deterministic finding must still become primary
      const result = deduplicateFindings([modelFinding, deterministicFinding], {
        repositoryId: "repo-1",
      });

      expect(result.findings).toHaveLength(1);
      const merged = result.findings[0]!;
      expect(merged.detectionSource).toBe("deterministic");
      expect(merged.sources).toEqual(["deterministic", "model"]);
      expect(merged.matchedSignatures).toContain("SEC_OPEN_REDIRECT");
      expect(merged.lineStart).toBe(14);
      expect(merged.codeSnippet).toBe("res.redirect(next);");
      expect(merged.severity).toBe("HIGH");
      expect(merged.modelExplanation).toBe(
        "Attacker can supply an untrusted destination via req.query.next to perform phishing.",
      );
      expect(merged.explanation).toBe(
        "Attacker can supply an untrusted destination via req.query.next to perform phishing.",
      );
      expect(merged.remediation).toBe("Validate target starts with '/' and not '//'.");

      expect(result.mergeDecisions).toHaveLength(1);
      expect(result.mergeDecisions[0]).toMatchObject({
        fileLocation: "src/routes/auth.ts",
        cwe: "CWE-601",
        proximityLines: 5,
        primarySource: "deterministic",
        primaryLine: 14,
        mergedSources: ["deterministic", "model"],
        collapsedCount: 1,
      });
      expect(result.mergeDecisions[0]?.reason).toContain("deterministic");
      expect(result.mergeDecisions[0]?.reason).toContain("model");
    });

    it("never merges findings across different files, distant lines, different CWEs, or missing CWEs", () => {
      const detA = makeFinding({
        cwe: "CWE-918",
        fileLocation: "src/proxy-a.ts",
        lineStart: 10,
        codeSnippet: "fetch(url)",
        matchedSignatures: ["SEC_SSRF"],
      });
      const modelOtherFile = makeFinding({
        cwe: "CWE-918",
        fileLocation: "src/proxy-b.ts",
        lineStart: 10,
        codeSnippet: "await fetch(userUrl)",
        description: "Model SSRF in proxy-b",
      });
      const modelDistantLine = makeFinding({
        cwe: "CWE-918",
        fileLocation: "src/proxy-a.ts",
        lineStart: 25,
        codeSnippet: "await axios.get(otherUrl)",
        description: "Model SSRF far below",
      });
      const modelDifferentCwe = makeFinding({
        cwe: "CWE-79",
        fileLocation: "src/proxy-a.ts",
        lineStart: 11,
        codeSnippet: "res.send(html)",
        description: "Reflected XSS nearby",
      });
      const unknownCwe = makeFinding({
        cwe: undefined,
        type: "Misc Issue",
        title: "Uncategorized smell",
        description: "General issue",
        fileLocation: "src/proxy-a.ts",
        lineStart: 11,
        codeSnippet: "foo()",
      });

      const result = mergeNearDuplicateFindings([
        detA,
        modelOtherFile,
        modelDistantLine,
        modelDifferentCwe,
        unknownCwe,
      ]);

      expect(result.findings).toHaveLength(5);
      expect(result.mergeDecisions).toHaveLength(0);
    });

    it("prevents transitive runaway chaining beyond the proximity window", () => {
      const f1 = makeFinding({
        cwe: "CWE-89",
        fileLocation: "a.ts",
        lineStart: 10,
        codeSnippet: "q1",
      });
      const f2 = makeFinding({
        cwe: "CWE-89",
        fileLocation: "a.ts",
        lineStart: 14,
        codeSnippet: "q2",
      });
      const f3 = makeFinding({
        cwe: "CWE-89",
        fileLocation: "a.ts",
        lineStart: 18,
        codeSnippet: "q3",
      });

      const result = mergeNearDuplicateFindings([f1, f2, f3], { proximityLines: 5 });
      expect(result.findings).toHaveLength(2);
      expect(result.mergeDecisions).toHaveLength(1);
    });

    it("respects configurable proximityLines window (0 vs 15)", () => {
      const det = makeFinding({
        cwe: "CWE-601",
        fileLocation: "src/login.ts",
        lineStart: 10,
        codeSnippet: "res.redirect(target)",
        matchedSignatures: ["SEC_OPEN_REDIRECT"],
      });
      const model = makeFinding({
        cwe: "CWE-601",
        fileLocation: "src/login.ts",
        lineStart: 20,
        codeSnippet: "const url = req.query.next; res.redirect(url);",
        description: "Model open redirect",
      });

      // Distance is 10: does not merge at 0 or 5, merges at 15
      expect(mergeNearDuplicateFindings([det, model], { proximityLines: 0 }).findings).toHaveLength(
        2,
      );
      expect(mergeNearDuplicateFindings([det, model], { proximityLines: 5 }).findings).toHaveLength(
        2,
      );
      const merged = mergeNearDuplicateFindings([det, model], { proximityLines: 15 });
      expect(merged.findings).toHaveLength(1);
      expect(merged.mergeDecisions[0]?.proximityLines).toBe(15);
      expect(merged.mergeDecisions[0]?.primarySource).toBe("deterministic");
    });

    it("resolves same-source ties deterministically by severity, confidence, narrative richness, and line specificity", () => {
      const lowSev = makeFinding({
        cwe: "CWE-89",
        fileLocation: "db.ts",
        lineStart: 10,
        severity: "LOW",
        confidenceScore: 0.99,
        codeSnippet: "a",
      });
      const highSevLowerConf = makeFinding({
        cwe: "CWE-89",
        fileLocation: "db.ts",
        lineStart: 12,
        severity: "HIGH",
        confidenceScore: 0.5,
        codeSnippet: "b",
      });
      const highSevHigherConf = makeFinding({
        cwe: "CWE-89",
        fileLocation: "db.ts",
        lineStart: 13,
        severity: "HIGH",
        confidenceScore: 0.9,
        explanation: "Use bound SQL parameters.",
        codeSnippet: "c",
      });

      // Test both orders to verify tie-breaking is order-independent
      const res1 = mergeNearDuplicateFindings([lowSev, highSevLowerConf, highSevHigherConf]);
      const res2 = mergeNearDuplicateFindings([highSevHigherConf, highSevLowerConf, lowSev]);

      expect(res1.findings).toHaveLength(1);
      expect(res2.findings).toHaveLength(1);
      expect(res1.findings[0]?.severity).toBe("HIGH");
      expect(res1.findings[0]?.confidenceScore).toBe(0.9);
      expect(res1.findings[0]?.lineStart).toBe(13);
      expect(res2.findings[0]?.lineStart).toBe(13);

      // Helper utilities sanity checks
      expect(classifyFindingSource(lowSev)).toBe("model");
      expect(extractLineSpan({ fileLocation: "src/app.ts:40-44" })).toEqual({ start: 40, end: 44 });
      expect(lineIntervalDistance({ start: 10, end: 12 }, { start: 12, end: 15 })).toBe(0);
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
