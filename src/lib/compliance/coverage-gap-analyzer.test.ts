import { describe, expect, it } from "vitest";
import { analyzeCrossFrameworkCoverageGaps } from "./coverage-gap-analyzer";

describe("coverage-gap-analyzer", () => {
  it("reports 100% coverage and zero gaps when no findings exist", () => {
    const report = analyzeCrossFrameworkCoverageGaps([]);
    expect(report.overallCoveragePercent).toBe(100);
    expect(report.totalGaps).toBe(0);
    expect(report.unmappedFindingIds).toEqual([]);
    expect(report.frameworks).toHaveLength(3);
    expect(report.manifestDigest).toMatch(/^[a-f0-9]{64}$/);
  });

  it("computes partial coverage, flags failing controls across frameworks, and tracks unmapped findings", () => {
    const report = analyzeCrossFrameworkCoverageGaps([
      {
        id: "f-sqli",
        cwe: "CWE-89",
        severity: "CRITICAL",
        status: "OPEN",
        fingerprint: "fp-sqli-1",
      },
      {
        id: "f-unknown",
        cwe: "CWE-99999",
        severity: "LOW",
        status: "OPEN",
        fingerprint: "fp-unknown",
      },
    ]);

    expect(report.overallCoveragePercent).toBeLessThan(100);
    expect(report.totalGaps).toBeGreaterThan(0);
    expect(report.unmappedFindingIds).toEqual(["f-unknown"]);

    const allGapCitations = report.frameworks.flatMap((fw) =>
      fw.gaps.flatMap((g) => g.evidenceRefs),
    );
    expect(allGapCitations).toContain("fp-sqli-1");
  });

  it("produces deterministic manifestDigest regardless of framework coverage ties", () => {
    const findings = [
      { id: "f-1", cwe: "CWE-79", severity: "HIGH", status: "OPEN", fingerprint: "fp-1" },
    ];
    const r1 = analyzeCrossFrameworkCoverageGaps(findings);
    const r2 = analyzeCrossFrameworkCoverageGaps(findings);
    expect(r1.manifestDigest).toBe(r2.manifestDigest);
  });

  it("evaluates only the requested subset of frameworks", () => {
    const report = analyzeCrossFrameworkCoverageGaps(
      [{ id: "f-sqli", cwe: "CWE-89", severity: "CRITICAL", status: "OPEN" }],
      ["SOC2"],
    );
    expect(report.frameworks).toHaveLength(1);
    expect(report.frameworks[0].framework).toBe("SOC2");
    expect(report.frameworks[0].failingControls).toBeGreaterThan(0);
  });
});
