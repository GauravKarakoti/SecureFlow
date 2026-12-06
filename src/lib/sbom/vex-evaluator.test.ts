import { describe, expect, it } from "vitest";
import type { VulnerabilityMatch } from "@/types/sbom";
import {
  buildDependencyPurl,
  evaluateVexAgainstVulnerabilities,
  normalizePurl,
} from "./vex-evaluator";

const SAMPLE_VULNS: VulnerabilityMatch[] = [
  {
    dependency: {
      name: "lodash",
      version: "4.17.20",
      manifestFile: "package.json",
      ecosystem: "npm",
    },
    cveId: "CVE-2021-23337",
    severity: "HIGH",
    description: "Command injection in lodash",
    patchedVersion: "4.17.21",
  },
  {
    dependency: {
      name: "@babel/traverse",
      version: "7.22.0",
      manifestFile: "package.json",
      ecosystem: "npm",
    },
    cveId: "CVE-2023-45133",
    severity: "CRITICAL",
    description: "Arbitrary code execution",
    patchedVersion: "7.23.2",
  },
];

describe("vex-evaluator (#2442)", () => {
  it("normalizes scoped and unscoped PURLs", () => {
    expect(
      buildDependencyPurl({ ecosystem: "npm", name: "@babel/traverse", version: "7.22.0" }),
    ).toBe("pkg:npm/%40babel/traverse@7.22.0");
    expect(normalizePurl("pkg:npm/%40babel/traverse@7.22.0?vcs_url=git")).toEqual({
      base: "pkg:npm/@babel/traverse",
      version: "7.22.0",
    });
  });

  it("suppresses not_affected/fixed statements and keeps affected/under_investigation active", () => {
    const result = evaluateVexAgainstVulnerabilities(SAMPLE_VULNS, [
      {
        vulnerabilityId: "CVE-2021-23337",
        purl: "pkg:npm/lodash@4.17.20",
        status: "not_affected",
        justification: "vulnerable_code_not_in_execute_path",
        timestamp: "2026-12-01T10:00:00Z",
      },
      {
        vulnerabilityId: "CVE-2023-45133",
        purl: "pkg:npm/@babel/traverse@7.22.0",
        status: "under_investigation",
        timestamp: "2026-12-02T10:00:00Z",
      },
    ]);

    expect(result.suppressedVulnerabilities).toHaveLength(1);
    expect(result.suppressedVulnerabilities[0]?.vulnerability.cveId).toBe("CVE-2021-23337");
    expect(result.suppressedVulnerabilities[0]?.decision.justification).toBe(
      "vulnerable_code_not_in_execute_path",
    );
    expect(result.activeVulnerabilities).toHaveLength(1);
    expect(result.activeVulnerabilities[0]?.cveId).toBe("CVE-2023-45133");
    expect(result.underInvestigationCount).toBe(1);
  });

  it("prefers the most recent timestamp when multiple statements match", () => {
    const result = evaluateVexAgainstVulnerabilities(
      [SAMPLE_VULNS[0]!],
      [
        {
          vulnerabilityId: "CVE-2021-23337",
          purl: "pkg:npm/lodash@4.17.20",
          status: "not_affected",
          timestamp: "2026-11-01T00:00:00Z",
        },
        {
          vulnerabilityId: "CVE-2021-23337",
          purl: "pkg:npm/lodash@4.17.20",
          status: "affected",
          timestamp: "2026-12-05T00:00:00Z",
        },
      ],
    );

    expect(result.suppressedVulnerabilities).toHaveLength(0);
    expect(result.activeVulnerabilities).toHaveLength(1);
    expect(result.auditTrail[0]?.status).toBe("affected");
  });
});
