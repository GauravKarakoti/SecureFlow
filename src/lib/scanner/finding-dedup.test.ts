import { describe, expect, it } from "vitest";
import {
  computeCrossCommitKey,
  deduplicateFindings,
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
});
