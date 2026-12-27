import {
  prioritizeVulnerabilityMatches,
  type ExploitabilityInput,
  type ScoredVulnerabilityMatch,
} from "./cvss-epss-scorer";
import {
  advisePackageUpgrade,
  findShortestIntroductionPaths,
  type DependencyGraph,
} from "./dependency-graph";
import type { SeverityLevel } from "@/types/sbom";
import type { VulnerabilityMatch } from "./vulnerability-matcher";

export interface ReachabilityWeightedMatch extends ScoredVulnerabilityMatch {
  shortestDepth: number | null;
  isDirect: boolean;
  depthWeight: number;
  fixAvailable: boolean;
  weightedRiskScore: number;
  introductionPaths: string[][];
}

export interface AggregatedPackageRisk {
  packageName: string;
  shortestDepth: number | null;
  isDirect: boolean;
  introductionPaths: string[][];
  cveCount: number;
  cveIds: string[];
  highestSeverity: SeverityLevel;
  packageRiskScore: number;
  upgradeTarget: string | null;
  upgradeStrategy: "direct-bump" | "transitive-override";
  matches: ReachabilityWeightedMatch[];
}

const SEVERITY_ORDER_MAP: Record<SeverityLevel, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

function computeDepthWeight(shortestDepth: number | null): number {
  if (shortestDepth === null) return 0.7;
  if (shortestDepth <= 1) return 1.0;
  return Number(Math.max(0.5, 1 - (shortestDepth - 1) * 0.15).toFixed(4));
}

function pickHigherSeverity(a: SeverityLevel, b: SeverityLevel): SeverityLevel {
  const rankA = SEVERITY_ORDER_MAP[a] ?? 0;
  const rankB = SEVERITY_ORDER_MAP[b] ?? 0;
  return rankA >= rankB ? a : b;
}

/**
 * Weights vulnerability matches by shortest dependency-graph reachability depth,
 * EPSS/CVSS exploitability, and fix availability, then aggregates CVEs per package.
 */
export function aggregateReachablePackageRisks(input: {
  graph: DependencyGraph;
  matches: VulnerabilityMatch[];
  signalsById?: Record<string, ExploitabilityInput>;
}): AggregatedPackageRisk[] {
  if (!input.matches || input.matches.length === 0) {
    return [];
  }

  const prioritized = prioritizeVulnerabilityMatches(input.matches, input.signalsById ?? {});
  const byPackage = new Map<string, ReachabilityWeightedMatch[]>();

  for (const match of prioritized) {
    const pkg = match.dependency.name;
    const paths = findShortestIntroductionPaths(input.graph, pkg);
    const shortestDepth = paths.length > 0 ? Math.min(...paths.map((p) => p.length)) : null;
    const isDirect = shortestDepth === 1;
    const depthWeight = computeDepthWeight(shortestDepth);
    const fixAvailable = Boolean(match.patchedVersion && match.patchedVersion.trim().length > 0);
    const actionabilityBoost = fixAvailable ? 0.5 : 0;
    const weightedRiskScore = Number(
      (match.exploitability.compositeScore * depthWeight + actionabilityBoost).toFixed(3),
    );

    const enriched: ReachabilityWeightedMatch = {
      ...match,
      shortestDepth,
      isDirect,
      depthWeight,
      fixAvailable,
      weightedRiskScore,
      introductionPaths: paths,
    };

    const existing = byPackage.get(pkg) ?? [];
    existing.push(enriched);
    byPackage.set(pkg, existing);
  }

  const aggregated: AggregatedPackageRisk[] = [];
  for (const [packageName, pkgMatches] of byPackage.entries()) {
    pkgMatches.sort(
      (a, b) => b.weightedRiskScore - a.weightedRiskScore || a.cveId.localeCompare(b.cveId),
    );

    const top = pkgMatches[0]!;
    // Multi-CVE blast radius bonus capped so score remains bounded and monotonic
    const multiCveBonus = Math.min(2.0, (pkgMatches.length - 1) * 0.4);
    const packageRiskScore = Number((top.weightedRiskScore + multiCveBonus).toFixed(3));
    const fixedVersions = pkgMatches
      .map((m) => m.patchedVersion)
      .filter((v): v is string => Boolean(v && v.trim().length > 0));
    const upgradeTarget = fixedVersions[0] ?? null;
    const advice = advisePackageUpgrade(input.graph, packageName, upgradeTarget ?? "latest");

    let highestSeverity = top.severity;
    for (const m of pkgMatches) {
      highestSeverity = pickHigherSeverity(highestSeverity, m.severity);
    }

    aggregated.push({
      packageName,
      shortestDepth: top.shortestDepth,
      isDirect: top.isDirect,
      introductionPaths: top.introductionPaths,
      cveCount: pkgMatches.length,
      cveIds: pkgMatches.map((m) => m.cveId),
      highestSeverity,
      packageRiskScore,
      upgradeTarget,
      upgradeStrategy: advice.upgradeStrategy,
      matches: pkgMatches,
    });
  }

  return aggregated.sort(
    (a, b) => b.packageRiskScore - a.packageRiskScore || a.packageName.localeCompare(b.packageName),
  );
}
