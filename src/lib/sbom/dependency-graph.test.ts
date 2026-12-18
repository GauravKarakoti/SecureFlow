import { describe, expect, it } from "vitest";
import {
  advisePackageUpgrade,
  buildDependencyGraph,
  detectDependencyCycles,
  findShortestIntroductionPaths,
} from "./dependency-graph";
import { parsePackageLockWithGraph } from "./lockfile-parser";

describe("sbom dependency-graph (#2790)", () => {
  it("finds shortest introduction paths across diamond graphs", () => {
    const graph = buildDependencyGraph({
      directDependencies: ["express", "axios"],
      edges: [
        { from: "express", to: "qs" },
        { from: "express", to: "body-parser" },
        { from: "body-parser", to: "qs" },
        { from: "axios", to: "follow-redirects" },
      ],
    });

    expect(findShortestIntroductionPaths(graph, "qs")).toEqual([
      ["express", "qs"],
    ]);

    const advice = advisePackageUpgrade(graph, "qs", "6.13.1");
    expect(advice.upgradeStrategy).toBe("transitive-override");
    expect(advice.introducedBy).toEqual([["express", "qs"]]);
  });

  it("detects circular dependency cycles without stack overflow", () => {
    const graph = buildDependencyGraph({
      directDependencies: ["pkg-a"],
      edges: [
        { from: "pkg-a", to: "pkg-b" },
        { from: "pkg-b", to: "pkg-c" },
        { from: "pkg-c", to: "pkg-a" },
      ],
    });

    const cycles = detectDependencyCycles(graph);
    expect(cycles).toHaveLength(1);
    expect(cycles[0]).toEqual(["pkg-a", "pkg-b", "pkg-c", "pkg-a"]);
  });

  it("integrates with lockfile-parser via parsePackageLockWithGraph", () => {
    const lockJson = JSON.stringify({
      name: "demo-app",
      lockfileVersion: 3,
      packages: {
        "": { dependencies: { express: "^4.19.0" } },
        "node_modules/express": {
          version: "4.19.2",
          dependencies: { qs: "6.11.0" },
        },
        "node_modules/qs": { version: "6.11.0" },
      },
    });

    const result = parsePackageLockWithGraph(lockJson, "package-lock.json");
    expect(result.dependencies.length).toBe(2);
    expect(result.graph.directDependencies).toEqual(["express"]);
    expect(findShortestIntroductionPaths(result.graph, "qs")).toEqual([
      ["express", "qs"],
    ]);
  });
});
