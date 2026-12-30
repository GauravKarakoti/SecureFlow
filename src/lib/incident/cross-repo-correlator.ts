import {
  classifyIncidentBlastRadius,
  type BlastRadiusAssessment,
  type CorrelatedIncidentFinding,
  type IncidentEscalationLevel,
} from "./blast-radius";
import {
  evaluateSlaEscalation,
  type EscalationRoutingDecision,
  type IncidentSlaPolicy,
} from "./escalation-router";
import {
  coalesceIncidentAlertStorm,
  type AlertStormCoalesceResult,
  type IncidentStreamEvent,
} from "./storm-mttc-correlator";

export interface IncidentIndicatorFinding extends CorrelatedIncidentFinding {
  indicatorKey?: string | null;
  productionTier?: "tier0" | "tier1" | "tier2" | string | null;
}

export interface SharedIndicatorCluster {
  indicatorKey: string;
  affectedRepos: string[];
  affectedProdTiers: string[];
  findingCount: number;
}

export interface CrossRepoCorrelationResult {
  baseAssessment: BlastRadiusAssessment;
  upgradedEscalationLevel: IncidentEscalationLevel;
  upgradeTriggered: boolean;
  upgradeReasons: string[];
  indicatorClusters: SharedIndicatorCluster[];
}

const SEV_RANK: Record<IncidentEscalationLevel, number> = {
  SEV4: 1,
  SEV3: 2,
  SEV2: 3,
  SEV1: 4,
};

function maxSeverity(
  a: IncidentEscalationLevel,
  b: IncidentEscalationLevel,
): IncidentEscalationLevel {
  return SEV_RANK[a] >= SEV_RANK[b] ? a : b;
}

/**
 * Correlates incident findings across repositories by shared indicators (CVE,
 * secret fingerprint, CWE) and upgrades incident severity when cross-repo or
 * multi-production-tier thresholds are exceeded.
 */
export function correlateCrossRepoIncidents(
  findings: readonly IncidentIndicatorFinding[],
  options: {
    multiRepoUpgradeThreshold?: number;
    prodTierUpgradeThreshold?: number;
  } = {},
): CrossRepoCorrelationResult {
  const baseAssessment = classifyIncidentBlastRadius(findings);
  const multiRepoThreshold = Math.max(2, options.multiRepoUpgradeThreshold ?? 3);
  const prodTierThreshold = Math.max(1, options.prodTierUpgradeThreshold ?? 2);

  const clustersMap = new Map<string, { repos: Set<string>; tiers: Set<string>; count: number }>();

  for (const f of findings) {
    const key = (f.indicatorKey?.trim() || f.type.trim() || "UNKNOWN").toUpperCase();
    let cluster = clustersMap.get(key);
    if (!cluster) {
      cluster = { repos: new Set<string>(), tiers: new Set<string>(), count: 0 };
      clustersMap.set(key, cluster);
    }
    cluster.repos.add(f.repositoryId);
    if (f.productionTier?.trim()) {
      cluster.tiers.add(f.productionTier.trim().toLowerCase());
    }
    cluster.count += 1;
  }

  const indicatorClusters: SharedIndicatorCluster[] = Array.from(clustersMap.entries())
    .map(([indicatorKey, data]) => ({
      indicatorKey,
      affectedRepos: Array.from(data.repos).sort(),
      affectedProdTiers: Array.from(data.tiers).sort(),
      findingCount: data.count,
    }))
    .sort(
      (a, b) =>
        b.affectedRepos.length - a.affectedRepos.length ||
        a.indicatorKey.localeCompare(b.indicatorKey),
    );

  let upgradedEscalationLevel = baseAssessment.escalationLevel;
  const upgradeReasons: string[] = [];

  for (const cluster of indicatorClusters) {
    if (cluster.affectedRepos.length >= multiRepoThreshold) {
      upgradedEscalationLevel = maxSeverity(upgradedEscalationLevel, "SEV1");
      upgradeReasons.push(
        `Shared indicator '${cluster.indicatorKey}' spans ${cluster.affectedRepos.length} repositories (>= ${multiRepoThreshold})`,
      );
    } else if (
      cluster.affectedRepos.length >= 2 &&
      cluster.affectedProdTiers.length >= prodTierThreshold
    ) {
      upgradedEscalationLevel = maxSeverity(upgradedEscalationLevel, "SEV1");
      upgradeReasons.push(
        `Shared indicator '${cluster.indicatorKey}' impacts ${cluster.affectedProdTiers.length} production tiers across ${cluster.affectedRepos.length} repositories`,
      );
    }
  }

  return {
    baseAssessment,
    upgradedEscalationLevel,
    upgradeTriggered: upgradedEscalationLevel !== baseAssessment.escalationLevel,
    upgradeReasons,
    indicatorClusters,
  };
}

export interface CrossRepoCorrelationWithRouting extends CrossRepoCorrelationResult {
  routing: EscalationRoutingDecision;
}

export function correlateAndRouteEscalations(
  findings: readonly IncidentIndicatorFinding[],
  options: {
    openedAtMs: number;
    acknowledged?: boolean;
    nowMs?: number;
    policy?: IncidentSlaPolicy;
    multiRepoUpgradeThreshold?: number;
    prodTierUpgradeThreshold?: number;
  },
): CrossRepoCorrelationWithRouting {
  const correlated = correlateCrossRepoIncidents(findings, {
    multiRepoUpgradeThreshold: options.multiRepoUpgradeThreshold,
    prodTierUpgradeThreshold: options.prodTierUpgradeThreshold,
  });
  const routing = evaluateSlaEscalation({
    escalationLevel: correlated.upgradedEscalationLevel,
    openedAtMs: options.openedAtMs,
    acknowledged: options.acknowledged,
    nowMs: options.nowMs,
    policy: options.policy,
  });
  return {
    ...correlated,
    routing,
  };
}

/**
 * Correlates cross-repo findings and coalesces concurrent alert bursts for the same
 * indicator into deduplicated escalation clusters.
 */
export function correlateAndCoalesceIncidentStream(
  findings: readonly IncidentIndicatorFinding[],
  events: readonly IncidentStreamEvent[],
  options: {
    multiRepoUpgradeThreshold?: number;
    prodTierUpgradeThreshold?: number;
    burstWindowMs?: number;
  } = {},
): CrossRepoCorrelationResult & { storm: AlertStormCoalesceResult } {
  const correlated = correlateCrossRepoIncidents(findings, {
    multiRepoUpgradeThreshold: options.multiRepoUpgradeThreshold,
    prodTierUpgradeThreshold: options.prodTierUpgradeThreshold,
  });
  const storm = coalesceIncidentAlertStorm(events, {
    burstWindowMs: options.burstWindowMs,
  });
  return {
    ...correlated,
    storm,
  };
}
