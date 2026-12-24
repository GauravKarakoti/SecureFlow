import type { DependencyGraph } from "./dependency-graph";

export interface ReachableVulnerabilityPath {
  vulnerablePackage: string;
  shortestPath: string[];
  depth: number;
  reachableFromEntrypoint: boolean;
}

export interface CycleSafeReachabilityReport {
  reachable: ReachableVulnerabilityPath[];
  unreachablePackages: string[];
  cyclesDetected: string[][];
}

export function computeCycleSafeReachability(
  graph: DependencyGraph,
  entrypoints: readonly string[],
  vulnerablePackages: readonly string[],
  cyclesDetected: string[][] = [],
): CycleSafeReachabilityReport {
  const vulnSet = new Set(vulnerablePackages.map((p) => p.trim()).filter(Boolean));
  const bestPaths = new Map<string, string[]>();
  const visited = new Set<string>();
  const queue: Array<{ node: string; path: string[] }> = [];

  for (const entry of entrypoints) {
    const trimmed = entry.trim();
    if (!trimmed || visited.has(trimmed)) continue;
    visited.add(trimmed);
    queue.push({ node: trimmed, path: [trimmed] });
  }

  let head = 0;
  while (head < queue.length) {
    const current = queue[head++]!;
    if (vulnSet.has(current.node) && !bestPaths.has(current.node)) {
      bestPaths.set(current.node, current.path);
    }

    const neighbors = graph.adjacency.get(current.node) ?? [];
    for (const next of neighbors) {
      if (!visited.has(next)) {
        visited.add(next);
        queue.push({ node: next, path: [...current.path, next] });
      }
    }
  }

  const reachable: ReachableVulnerabilityPath[] = [];
  const unreachablePackages: string[] = [];

  for (const pkg of vulnSet) {
    const shortestPath = bestPaths.get(pkg);
    if (shortestPath) {
      reachable.push({
        vulnerablePackage: pkg,
        shortestPath,
        depth: shortestPath.length - 1,
        reachableFromEntrypoint: true,
      });
    } else {
      unreachablePackages.push(pkg);
    }
  }

  reachable.sort((a, b) => a.depth - b.depth || a.vulnerablePackage.localeCompare(b.vulnerablePackage));
  unreachablePackages.sort((a, b) => a.localeCompare(b));

  return {
    reachable,
    unreachablePackages,
    cyclesDetected,
  };
}

export function boundedDamerauLevenshtein(a: string, b: string): number {
  const lenA = a.length;
  const lenB = b.length;
  if (lenA === 0) return lenB;
  if (lenB === 0) return lenA;

  const dp: number[][] = Array.from({ length: lenA + 1 }, () =>
    new Array<number>(lenB + 1).fill(0),
  );
  for (let i = 0; i <= lenA; i++) dp[i]![0] = i;
  for (let j = 0; j <= lenB; j++) dp[0]![j] = j;

  for (let i = 1; i <= lenA; i++) {
    for (let j = 1; j <= lenB; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(
        dp[i - 1]![j]! + 1,
        dp[i]![j - 1]! + 1,
        dp[i - 1]![j - 1]! + cost,
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, dp[i - 2]![j - 2]! + cost);
      }
      dp[i]![j] = val;
    }
  }

  return dp[lenA]![lenB]!;
}
