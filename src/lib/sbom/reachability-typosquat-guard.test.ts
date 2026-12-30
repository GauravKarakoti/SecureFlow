import { describe, expect, it } from "vitest";
import { buildDependencyGraph, computeCycleSafeVulnerablePaths } from "./dependency-graph";
import { detectReachableTyposquatRisks } from "./typosquat-detector";
import { boundedDamerauLevenshtein } from "./reachability-typosquat-guard";

describe("reachability-typosquat-guard", () => {
  it("computes shortest reachable paths safely even with dependency cycles", () => {
    const graph = buildDependencyGraph({
      directDependencies: ["express"],
      edges: [
        { from: "express", to: "body-parser" },
        { from: "body-parser", to: "lodahs" },
        { from: "lodahs", to: "express" }, // cycle!
        { from: "orphan-dev", to: "unused-vuln" },
      ],
    });

    const report = computeCycleSafeVulnerablePaths(graph, ["lodahs", "unused-vuln"]);
    expect(report.cyclesDetected.length).toBeGreaterThanOrEqual(1);
    expect(report.reachable).toEqual([
      {
        vulnerablePackage: "lodahs",
        shortestPath: ["express", "body-parser", "lodahs"],
        depth: 2,
        reachableFromEntrypoint: true,
      },
    ]);
    expect(report.unreachablePackages).toEqual(["unused-vuln"]);
  });

  it("escalates typosquat risks that are also reachable from production entrypoints", () => {
    expect(boundedDamerauLevenshtein("lodahs", "lodash")).toBe(1);

    const graph = buildDependencyGraph({
      directDependencies: ["express"],
      edges: [{ from: "express", to: "lodahs" }],
    });

    const risks = detectReachableTyposquatRisks(
      [
        { name: "lodahs", version: "1.0.0", manifestFile: "package.json", ecosystem: "npm" },
        { name: "axois", version: "1.0.0", manifestFile: "package.json", ecosystem: "npm" },
      ],
      graph,
    );

    const lodahsRisk = risks.find((r) => r.dependency.name === "lodahs");
    const axoisRisk = risks.find((r) => r.dependency.name === "axois");
    expect(lodahsRisk?.reachable).toBe(true);
    expect(lodahsRisk?.severity).toBe("CRITICAL");
    expect(axoisRisk?.reachable).toBe(false);
    expect(axoisRisk?.severity).toBe("HIGH");
  });
});
