import type { MissingPolicyDependency, PolicyGraphNode } from "./dependency-graph";

/**
 * Policy Pack Dependency Validator & Circular Prerequisite Detector (#2376)
 */

export interface PolicyPackDescriptor extends PolicyGraphNode {
  name: string;
  version?: string;
  enabled?: boolean;
}

export interface PackValidationReport {
  valid: boolean;
  activationOrder: string[];
  duplicateIds: string[];
  disabledPrerequisites: Array<{ packId: string; disabledDepId: string }>;
  missingPrerequisites: MissingPolicyDependency[];
  cyclePath: string[] | null;
  errors: string[];
}

function findCycleAndOrder(packs: readonly PolicyPackDescriptor[]): {
  cyclePath: string[] | null;
  missingPrerequisites: MissingPolicyDependency[];
  activationOrder: string[];
} {
  const nodeMap = new Map<string, PolicyPackDescriptor>();
  for (const p of packs) {
    nodeMap.set(p.id, p);
  }

  const missingPrerequisites: MissingPolicyDependency[] = [];
  for (const p of packs) {
    for (const depId of p.dependsOn ?? []) {
      if (!nodeMap.has(depId)) {
        missingPrerequisites.push({ policyId: p.id, missingId: depId });
      }
    }
  }

  // 3-color DFS for cycle detection (0 = unvisited, 1 = visiting, 2 = visited)
  const state = new Map<string, number>();
  const stack: string[] = [];
  let cyclePath: string[] | null = null;

  function dfs(id: string): boolean {
    state.set(id, 1);
    stack.push(id);

    const node = nodeMap.get(id);
    for (const depId of node?.dependsOn ?? []) {
      if (!nodeMap.has(depId)) continue;
      const depState = state.get(depId) ?? 0;
      if (depState === 1) {
        const startIdx = stack.indexOf(depId);
        cyclePath = [...stack.slice(startIdx), depId];
        return true;
      }
      if (depState === 0 && dfs(depId)) {
        return true;
      }
    }

    stack.pop();
    state.set(id, 2);
    return false;
  }

  for (const p of packs) {
    if ((state.get(p.id) ?? 0) === 0 && dfs(p.id)) {
      return { cyclePath, missingPrerequisites, activationOrder: [] };
    }
  }

  if (missingPrerequisites.length > 0) {
    return { cyclePath: null, missingPrerequisites, activationOrder: [] };
  }

  const visited = new Set<string>();
  const activationOrder: string[] = [];

  function visit(id: string): void {
    if (visited.has(id)) return;
    visited.add(id);
    const node = nodeMap.get(id);
    if (!node) return;
    for (const depId of node.dependsOn ?? []) {
      visit(depId);
    }
    activationOrder.push(id);
  }

  for (const p of packs) {
    visit(p.id);
  }

  return { cyclePath: null, missingPrerequisites, activationOrder };
}

/**
 * Validate a collection of policy packs for duplicate IDs, missing or disabled prerequisites,
 * and dependency cycles, returning a deterministic topological activation order.
 */
export function validatePolicyPackGraph(
  packs: readonly PolicyPackDescriptor[],
): PackValidationReport {
  const seen = new Set<string>();
  const duplicateIds = new Set<string>();
  const enabledMap = new Map<string, boolean>();
  const uniquePacks: PolicyPackDescriptor[] = [];

  for (const pack of packs) {
    if (seen.has(pack.id)) {
      duplicateIds.add(pack.id);
      continue;
    }
    seen.add(pack.id);
    enabledMap.set(pack.id, pack.enabled !== false);
    uniquePacks.push(pack);
  }

  const disabledPrerequisites: Array<{ packId: string; disabledDepId: string }> = [];
  for (const pack of uniquePacks) {
    if (pack.enabled === false) continue;
    for (const depId of pack.dependsOn ?? []) {
      if (enabledMap.has(depId) && enabledMap.get(depId) === false) {
        disabledPrerequisites.push({ packId: pack.id, disabledDepId: depId });
      }
    }
  }

  const activePacks = uniquePacks.filter((p) => p.enabled !== false);
  const {
    cyclePath,
    missingPrerequisites: rawMissing,
    activationOrder,
  } = findCycleAndOrder(activePacks);
  const missingPrerequisites = rawMissing.filter((m) => !enabledMap.has(m.missingId));

  const errors: string[] = [];
  if (duplicateIds.size > 0) {
    errors.push(`Duplicate policy pack IDs: ${[...duplicateIds].join(", ")}`);
  }
  for (const d of disabledPrerequisites) {
    errors.push(`Enabled pack "${d.packId}" depends on disabled pack "${d.disabledDepId}"`);
  }
  if (cyclePath) {
    errors.push(`Circular policy dependency detected: ${cyclePath.join(" -> ")}`);
  }
  if (missingPrerequisites.length > 0) {
    const details = missingPrerequisites
      .map((m) => `"${m.policyId}" -> "${m.missingId}"`)
      .join(", ");
    errors.push(`Missing prerequisite policy dependencies: ${details}`);
  }

  const valid =
    duplicateIds.size === 0 &&
    disabledPrerequisites.length === 0 &&
    cyclePath === null &&
    missingPrerequisites.length === 0;

  return {
    valid,
    activationOrder: valid ? activationOrder : [],
    duplicateIds: [...duplicateIds],
    disabledPrerequisites,
    missingPrerequisites,
    cyclePath,
    errors,
  };
}
