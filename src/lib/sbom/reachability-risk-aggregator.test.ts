import { describe, expect, it } from "vitest";
import { buildDependencyGraph } from "./dependency-graph";
import { aggregateReachablePackageRisks } from "./reachability-risk-aggregator";
import type { VulnerabilityMatch } from "./vulnerability-matcher";

describe("reachability-risk-aggregator", () => {
  it("prioritizes direct dependencies over deep transitive ones for equal CVSS/EPSS", () => {
    const graph = buildDependencyGraph({
      directDependencies: ["express", "wrapper-a"],
      edges: [
        { from: "wrapper-a", to: "wrapper-b" },
        { from: "wrapper-b", to: "lodash" },
      ],
    });

    const matches: VulnerabilityMatch[] = [
      {
        dependency: {
          name: "lodash",
          version: "4.17.20",
          manifestFile: "package.json",
          ecosystem: "npm",
        },
        cveId: "CVE-2024-1111",
        severity: "HIGH",
        description: "Transitive depth 3",
        patchedVersion: "4.17.21",
      },
      {
        dependency: {
          name: "express",
          version: "4.18.0",
          manifestFile: "package.json",
          ecosystem: "npm",
        },
        cveId: "CVE-2024-2222",
        severity: "HIGH",
        description: "Direct depth 1",
        patchedVersion: "4.19.2",
      },
    ];

    const risks = aggregateReachablePackageRisks({
      graph,
      matches,
      signalsById: {
        "CVE-2024-1111": { cvssScore: 7.5, epssScore: 0.4 },
        "CVE-2024-2222": { cvssScore: 7.5, epssScore: 0.4 },
      },
    });

    expect(risks).toHaveLength(2);
    expect(risks[0].packageName).toBe("express");
    expect(risks[0].isDirect).toBe(true);
    expect(risks[0].upgradeStrategy).toBe("direct-bump");
    expect(risks[1].packageName).toBe("lodash");
    expect(risks[1].shortestDepth).toBe(3);
    expect(risks[1].upgradeStrategy).toBe("transitive-override");
  });

  it("aggregates multiple CVEs on the same diamond-graph package and breaks ties by EPSS", () => {
    const graph = buildDependencyGraph({
      directDependencies: ["pkg-left", "pkg-right"],
      edges: [
        { from: "pkg-left", to: "shared-vuln" },
        { from: "pkg-right", to: "shared-vuln" },
      ],
    });

    const matches: VulnerabilityMatch[] = [
      {
        dependency: {
          name: "shared-vuln",
          version: "1.0.0",
          manifestFile: "package.json",
          ecosystem: "npm",
        },
        cveId: "CVE-2024-0001",
        severity: "MEDIUM",
        description: "No fix yet",
        patchedVersion: null,
      },
      {
        dependency: {
          name: "shared-vuln",
          version: "1.0.0",
          manifestFile: "package.json",
          ecosystem: "npm",
        },
        cveId: "CVE-2024-0002",
        severity: "HIGH",
        description: "Patch available",
        patchedVersion: "1.0.2",
      },
    ];

    const risks = aggregateReachablePackageRisks({
      graph,
      matches,
      signalsById: {
        "CVE-2024-0001": { cvssScore: 6.5, epssScore: 0.1 },
        "CVE-2024-0002": { cvssScore: 7.5, epssScore: 0.85 },
      },
    });

    expect(risks).toHaveLength(1);
    expect(risks[0].cveCount).toBe(2);
    expect(risks[0].cveIds).toEqual(["CVE-2024-0002", "CVE-2024-0001"]);
    expect(risks[0].upgradeTarget).toBe("1.0.2");
    expect(risks[0].introductionPaths).toHaveLength(2);
  });
});
