import {
  auditLockfileSha512Coverage,
  validateSriIntegrityHash,
  type LockfileEntryIntegrityAudit,
} from "./integrity-spdx-gate";

export type LockfileIssueCode =
  | "INVALID_JSON"
  | "MISSING_INTEGRITY"
  | "WEAK_SHA1_INTEGRITY"
  | "MALFORMED_INTEGRITY"
  | "INSECURE_TARBALL_URL"
  | "DEPENDENCY_CYCLE";

export interface LockfileIntegrityIssue {
  code: LockfileIssueCode;
  packageName: string;
  message: string;
}

export interface LockfileIntegrityReport {
  valid: boolean;
  checkedPackages: number;
  cycles: string[][];
  issues: LockfileIntegrityIssue[];
}

function isReadonlyMapGraph(
  graph: ReadonlyMap<string, readonly string[]> | Readonly<Record<string, readonly string[]>>,
): graph is ReadonlyMap<string, readonly string[]> {
  return graph instanceof Map;
}

export function detectDependencyCycles(
  graph: ReadonlyMap<string, readonly string[]> | Readonly<Record<string, readonly string[]>>,
): string[][] {
  const getNeighbors = (node: string): readonly string[] =>
    isReadonlyMapGraph(graph) ? (graph.get(node) ?? []) : (graph[node] ?? []);
  const nodes = (isReadonlyMapGraph(graph) ? Array.from(graph.keys()) : Object.keys(graph)).sort();

  const state = new Map<string, "VISITING" | "VISITED">();
  const stack: string[] = [];
  const cycles: string[][] = [];
  const seenSignatures = new Set<string>();

  function dfs(node: string) {
    state.set(node, "VISITING");
    stack.push(node);

    for (const next of [...getNeighbors(node)].sort()) {
      const nextState = state.get(next);
      if (nextState === "VISITING") {
        const startIdx = stack.indexOf(next);
        if (startIdx !== -1) {
          const cycle = [...stack.slice(startIdx), next];
          const sig = cycle.join("->");
          if (!seenSignatures.has(sig)) {
            seenSignatures.add(sig);
            cycles.push(cycle);
          }
        }
      } else if (!nextState) {
        dfs(next);
      }
    }

    stack.pop();
    state.set(node, "VISITED");
  }

  for (const node of nodes) {
    if (!state.has(node)) dfs(node);
  }

  return cycles;
}

export function verifyPackageLockIntegrity(content: string): LockfileIntegrityReport {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(content) as Record<string, unknown>;
  } catch {
    return {
      valid: false,
      checkedPackages: 0,
      cycles: [],
      issues: [
        { code: "INVALID_JSON", packageName: "package-lock.json", message: "Malformed JSON" },
      ],
    };
  }

  const issues: LockfileIntegrityIssue[] = [];
  const graph = new Map<string, string[]>();
  let checkedPackages = 0;

  const packagesObj =
    parsed.packages && typeof parsed.packages === "object"
      ? (parsed.packages as Record<string, Record<string, unknown>>)
      : null;

  if (packagesObj) {
    for (const [pkgPath, meta] of Object.entries(packagesObj)) {
      if (!pkgPath || !meta || typeof meta !== "object") continue;
      if (meta.link === true) continue;
      const pkgName = pkgPath.replace(/^.*node_modules\//, "");
      checkedPackages += 1;

      const resolved = typeof meta.resolved === "string" ? meta.resolved.trim() : "";
      const integrity = typeof meta.integrity === "string" ? meta.integrity.trim() : "";

      if (resolved && !resolved.startsWith("https://")) {
        issues.push({
          code: "INSECURE_TARBALL_URL",
          packageName: pkgName,
          message: `Resolved tarball URL is not HTTPS: ${resolved}`,
        });
      }

      if (!integrity) {
        issues.push({
          code: "MISSING_INTEGRITY",
          packageName: pkgName,
          message: `Package "${pkgName}" is missing a cryptographic integrity hash`,
        });
      } else {
        const sriCheck = validateSriIntegrityHash(integrity);
        if (sriCheck.algorithm === "sha1" || integrity.startsWith("sha1-")) {
          issues.push({
            code: "WEAK_SHA1_INTEGRITY",
            packageName: pkgName,
            message: `Package "${pkgName}" uses weak sha1 integrity instead of sha512`,
          });
        } else if (!sriCheck.validFormat || sriCheck.isWeak) {
          issues.push({
            code: "MALFORMED_INTEGRITY",
            packageName: pkgName,
            message: `Package "${pkgName}" has malformed or weak integrity (${sriCheck.reason ?? "invalid SRI"})`,
          });
        }
      }

      const deps =
        meta.dependencies && typeof meta.dependencies === "object"
          ? Object.keys(meta.dependencies as Record<string, unknown>)
          : [];
      graph.set(pkgName, deps);
    }
  }

  const cycles = detectDependencyCycles(graph);
  for (const cycle of cycles) {
    issues.push({
      code: "DEPENDENCY_CYCLE",
      packageName: cycle[0]!,
      message: `Cyclic dependency detected: ${cycle.join(" -> ")}`,
    });
  }

  return {
    valid: issues.length === 0,
    checkedPackages,
    cycles,
    issues,
  };
}

/**
 * Audits all resolved packages in a `package-lock.json` string for SHA-512 SRI coverage.
 */
export function auditPackageLockSha512Coverage(
  content: string,
): LockfileEntryIntegrityAudit {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(content) as Record<string, unknown>;
  } catch {
    return {
      totalPackages: 0,
      sha512Count: 0,
      sha512CoveragePct: 0,
      weakOrMalformedPackages: [
        { packageName: "package-lock.json", reason: "Malformed JSON lockfile." },
      ],
    };
  }

  const packagesObj =
    parsed.packages && typeof parsed.packages === "object"
      ? (parsed.packages as Record<string, Record<string, unknown>>)
      : null;

  if (!packagesObj) {
    return {
      totalPackages: 0,
      sha512Count: 0,
      sha512CoveragePct: 100,
      weakOrMalformedPackages: [],
    };
  }

  const entries: Array<{ packageName: string; integrity?: string | null }> = [];
  for (const [pkgPath, meta] of Object.entries(packagesObj)) {
    if (!pkgPath || !meta || typeof meta !== "object") continue;
    if (meta.link === true) continue;
    const pkgName = pkgPath.replace(/^.*node_modules\//, "");
    entries.push({
      packageName: pkgName,
      integrity: typeof meta.integrity === "string" ? meta.integrity : null,
    });
  }

  return auditLockfileSha512Coverage(entries);
}
