import { describe, expect, it } from "vitest";
import {
  areCwesEquivalent,
  deduplicateCrossPassFindings,
  getCweEquivalenceGroup,
} from "./cross-pass-dedup";
import { deduplicateFindings } from "./finding-dedup";

type CrossPassTestFinding = {
  severity: string;
  confidence?: number;
  crossPassMeta?: {
    clusterSize: number;
    equivalenceGroup: string;
    minLine: number;
    maxLine: number;
    mergedSources: string[];
    mergedSignatures: string[];
  };
};

describe("cross-pass-dedup", () => {
  it("recognizes CWE equivalence groups across related weaknesses", () => {
    expect(getCweEquivalenceGroup("CWE-89")).toBe("CWE-GROUP-SQLI");
    expect(getCweEquivalenceGroup("cwe-564")).toBe("CWE-GROUP-SQLI");
    expect(areCwesEquivalent("CWE-79", "CWE-80")).toBe(true);
    expect(areCwesEquivalent("CWE-79", "CWE-89")).toBe(false);
  });

  it("clusters deterministic and LLM findings within +-3 lines and keeps highest-confidence record", () => {
    const result = deduplicateCrossPassFindings([
      {
        fileLocation: "src/api/users.ts",
        lineNumber: 42,
        severity: "HIGH",
        confidence: 0.72,
        cweId: "CWE-564",
        pass: "llm",
        ruleId: "llm-sqli",
        title: "Possible SQL injection",
      },
      {
        fileLocation: "./src/api/users.ts",
        lineNumber: 44,
        severity: "CRITICAL",
        confidence: 0.96,
        cweId: "CWE-89",
        pass: "deterministic",
        ruleId: "semgrep-sqli",
        title: "Unsanitized SQL query",
        complianceTags: ["OWASP-A03"],
      },
    ]);

    expect(result.findings).toHaveLength(1);
    expect(result.telemetry.collapsedCount).toBe(1);
    expect(result.telemetry.clustersMerged).toBe(1);

    const first = result.findings[0] as unknown as CrossPassTestFinding;
    expect(first.severity).toBe("CRITICAL");
    expect(first.confidence).toBe(0.96);
    expect(first.crossPassMeta).toMatchObject({
      clusterSize: 2,
      equivalenceGroup: "CWE-GROUP-SQLI",
      minLine: 42,
      maxLine: 44,
    });
    expect(first.crossPassMeta?.mergedSources).toEqual(["llm", "deterministic"]);
    expect(first.crossPassMeta?.mergedSignatures).toHaveLength(2);
  });

  it("preserves distinct vulnerabilities outside the line window or with unrelated CWEs", () => {
    const result = deduplicateCrossPassFindings([
      {
        fileLocation: "src/api/users.ts",
        lineNumber: 10,
        severity: "HIGH",
        confidence: 0.9,
        cweId: "CWE-89",
        pass: "deterministic",
      },
      {
        fileLocation: "src/api/users.ts",
        lineNumber: 15, // outside +-3 window
        severity: "HIGH",
        confidence: 0.85,
        cweId: "CWE-89",
        pass: "llm",
      },
      {
        fileLocation: "src/api/users.ts",
        lineNumber: 11, // inside window, different CWE family
        severity: "MEDIUM",
        confidence: 0.8,
        cweId: "CWE-79",
        pass: "taint",
      },
    ]);

    expect(result.findings).toHaveLength(3);
    expect(result.telemetry.collapsedCount).toBe(0);
  });

  it("wires cross-pass deduplication into deduplicateFindings when enabled", () => {
    const result = deduplicateFindings(
      [
        {
          fileLocation: "src/routes/search.ts",
          lineNumber: 20,
          severity: "MEDIUM",
          confidence: 0.65,
          cweId: "CWE-80",
          title: "Reflected output",
          snippet: "res.send(q)",
        } as never,
        {
          fileLocation: "src/routes/search.ts",
          lineNumber: 22,
          severity: "HIGH",
          confidence: 0.92,
          cweId: "CWE-79",
          title: "Cross-site scripting",
          snippet: "return res.send(q);",
        } as never,
      ],
      { enableCrossPass: true, crossPassLineWindow: 3 },
    );

    expect(result.findings).toHaveLength(1);
    expect(result.telemetry.collapsedCount).toBe(1);
    expect((result.findings[0] as unknown as { severity: string }).severity).toBe("HIGH");
  });
});
