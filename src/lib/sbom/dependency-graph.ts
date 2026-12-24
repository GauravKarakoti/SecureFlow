/**
 * Transitive SBOM dependency graph builder with BFS root-cause path
 * attribution, iterative cycle detection, and upgrade-path advisor (#2790).
 */
import {
  computeCycleSafeReachability,
  type CycleSafeReachabilityReport,
} from "./reachability-typosquat-guard";

export interface DependencyEdge {
  from: string;
  to: string;
}

export interface DependencyGraph {
  directDependencies: string[];
  adjacency: Map<string, string[]>;
  versions: Map<string, string>;
}

export interface UpgradeAdvice {
  targetPackage: string;
  introducedBy: string[][];
  recommendedVersion: string;
  upgradeStrategy: "direct-bump" | "transitive-override";
}

export function buildDependencyGraph(input: {
  directDependencies: readonly string[];
  edges: readonly DependencyEdge[];
  versions?: ReadonlyMap<string, string>;
}): DependencyGraph {
  const adjacency = new Map<string, string[]>();
  const directSet = new Set(input.directDependencies.map((d) => d.trim()).filter(Boolean));

  for (const dep of directSet) {
    if (!adjacency.has(dep)) adjacency.set(dep, []);
  }

  for (const edge of input.edges) {
    const from = edge.from.trim();
    const to = edge.to.trim();
    if (!from || !to) continue;
    const list = adjacency.get(from) ?? [];
    if (!list.includes(to)) list.push(to);
    adjacency.set(from, list);
    if (!adjacency.has(to)) adjacency.set(to, []);
  }

  for (const list of adjacency.values()) {
    list.sort((a, b) => a.localeCompare(b));
  }

  return {
    directDependencies: Array.from(directSet).sort((a, b) => a.localeCompare(b)),
    adjacency,
    versions: new Map(input.versions ?? []),
  };
}

/**
 * Iterative 3-color DFS cycle detector so deep or circular peer/dev graphs
 * never overflow the JS call stack.
 */
export function detectDependencyCycles(graph: DependencyGraph): string[][] {
  const state = new Map<string, 0 | 1 | 2>(); // 0=unvisited, 1=visiting, 2=done
  const cycles: string[][] = [];

  for (const startNode of graph.adjacency.keys()) {
    if ((state.get(startNode) ?? 0) !== 0) continue;

    const stack: Array<{ node: string; neighborIdx: number }> = [
      { node: startNode, neighborIdx: 0 },
    ];
    const path: string[] = [startNode];
    state.set(startNode, 1);

    while (stack.length > 0) {
      const top = stack[stack.length - 1]!;
      const neighbors = graph.adjacency.get(top.node) ?? [];

      if (top.neighborIdx >= neighbors.length) {
        state.set(top.node, 2);
        stack.pop();
        path.pop();
        continue;
      }

      const next = neighbors[top.neighborIdx]!;
      top.neighborIdx += 1;

      const nextState = state.get(next) ?? 0;
      if (nextState === 1) {
        const cycleStart = path.indexOf(next);
        if (cycleStart !== -1) {
          cycles.push([...path.slice(cycleStart), next]);
        }
      } else if (nextState === 0) {
        state.set(next, 1);
        path.push(next);
        stack.push({ node: next, neighborIdx: 0 });
      }
    }
  }

  return cycles;
}

/**
 * BFS shortest-path root-cause attribution from direct dependencies to `targetPackage`.
 */
export function findShortestIntroductionPaths(
  graph: DependencyGraph,
  targetPackage: string,
): string[][] {
  const target = targetPackage.trim();
  if (!target) return [];

  const queue: string[][] = [];
  const bestDepth = new Map<string, number>();

  for (const direct of graph.directDependencies) {
    if (direct === target) {
      return [[direct]];
    }
    queue.push([direct]);
    bestDepth.set(direct, 1);
  }

  const results: string[][] = [];
  let foundDepth = Infinity;

  while (queue.length > 0) {
    const path = queue.shift()!;
    if (path.length >= foundDepth) continue;

    const current = path[path.length - 1]!;
    const neighbors = graph.adjacency.get(current) ?? [];

    for (const next of neighbors) {
      const nextDepth = path.length + 1;
      if (next === target) {
        foundDepth = Math.min(foundDepth, nextDepth);
        results.push([...path, next]);
        continue;
      }

      const prevBest = bestDepth.get(next);
      if (prevBest === undefined || nextDepth <= prevBest) {
        if (!path.includes(next)) {
          bestDepth.set(next, nextDepth);
          queue.push([...path, next]);
        }
      }
    }
  }

  return results;
}

export function advisePackageUpgrade(
  graph: DependencyGraph,
  targetPackage: string,
  recommendedVersion: string,
): UpgradeAdvice {
  const introducedBy = findShortestIntroductionPaths(graph, targetPackage);
  const isDirect = introducedBy.some((p) => p.length === 1);
  return {
    targetPackage,
    introducedBy,
    recommendedVersion,
    upgradeStrategy: isDirect ? "direct-bump" : "transitive-override",
  };
}

export function extractNpmLockfileEdges(content: string): {
  directDependencies: string[];
  edges: DependencyEdge[];
  versions: Map<string, string>;
} {
  try {
    const parsed = JSON.parse(content) as {
      packages?: Record<
        string,
        { version?: string; dependencies?: Record<string, string> }
      >;
    };
    const directDependencies: string[] = [];
    const edges: DependencyEdge[] = [];
    const versions = new Map<string, string>();

    const packages = parsed.packages ?? {};
    const rootPkg = packages[""];
    if (rootPkg?.dependencies) {
      for (const name of Object.keys(rootPkg.dependencies)) {
        directDependencies.push(name);
      }
    }

    for (const [pkgPath, meta] of Object.entries(packages)) {
      if (!pkgPath) continue;
      const match = pkgPath.match(/(?:.*node_modules\/)((?:@[^/]+\/)?[^/]+)$/);
      const name = match?.[1] ?? pkgPath.replace(/^node_modules\//, "");
      if (meta.version && !versions.has(name)) {
        versions.set(name, meta.version);
      }
      if (meta.dependencies) {
        for (const depName of Object.keys(meta.dependencies)) {
          edges.push({ from: name, to: depName });
        }
      }
    }

    return { directDependencies, edges, versions };
  } catch {
    return { directDependencies: [], edges: [], versions: new Map() };
  }
}

export function computeCycleSafeVulnerablePaths(
  graph: DependencyGraph,
  vulnerablePackages: readonly string[],
  entrypoints: readonly string[] = graph.directDependencies,
): CycleSafeReachabilityReport {
  const cycles = detectDependencyCycles(graph);
  return computeCycleSafeReachability(graph, entrypoints, vulnerablePackages, cycles);
}
