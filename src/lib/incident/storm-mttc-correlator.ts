import type { IncidentEscalationLevel } from "./blast-radius";

export interface IncidentStreamEvent {
  eventId: string;
  indicatorKey: string;
  repositoryId: string;
  escalationLevel: IncidentEscalationLevel;
  detectedAtMs: number;
}

export interface CoalescedAlertCluster {
  rootEventId: string;
  indicatorKey: string;
  effectiveEscalationLevel: IncidentEscalationLevel;
  firstDetectedAtMs: number;
  lastDetectedAtMs: number;
  affectedRepos: string[];
  suppressedChildIds: string[];
  totalEventCount: number;
  suppressionBrokenBySeverityJump: boolean;
}

export interface AlertStormCoalesceResult {
  dispatchedClusters: CoalescedAlertCluster[];
  totalInputEvents: number;
  totalSuppressedEvents: number;
}

export interface IncidentVelocityRecord {
  id: string;
  escalationLevel: IncidentEscalationLevel;
  exposedAtMs?: number | null;
  detectedAtMs: number;
  containedAtMs?: number | null;
}

export interface IncidentVelocityMetrics {
  sampleCount: number;
  mttdSampleCount: number;
  mttcSampleCount: number;
  p50MttdMinutes: number | null;
  p95MttdMinutes: number | null;
  p50MttcMinutes: number | null;
  p95MttcMinutes: number | null;
  activeUncontainedCount: number;
  activeCriticalBreachCount: number;
  containmentRegressionDetected: boolean;
}

const SEV_WEIGHT: Record<IncidentEscalationLevel, number> = {
  SEV4: 1,
  SEV3: 2,
  SEV2: 3,
  SEV1: 4,
};

function percentileSortedMinutes(sorted: readonly number[], p: number): number | null {
  if (sorted.length === 0) return null;
  if (sorted.length === 1) return Number(sorted[0]!.toFixed(2));
  const rank = (Math.min(100, Math.max(0, p)) / 100) * (sorted.length - 1);
  const lo = Math.floor(rank);
  const hi = Math.ceil(rank);
  const weight = rank - lo;
  return Number((sorted[lo]! + (sorted[hi]! - sorted[lo]!) * weight).toFixed(2));
}

/**
 * Coalesces high-velocity cross-repo incident alerts sharing an indicator key
 * within sliding `burstWindowMs` windows, breaking suppression when severity
 * escalates above the active cluster baseline.
 */
export function coalesceIncidentAlertStorm(
  events: readonly IncidentStreamEvent[],
  options: {
    burstWindowMs?: number;
    severityEscalationBreaksSuppression?: boolean;
  } = {},
): AlertStormCoalesceResult {
  const burstWindowMs = Math.max(1_000, Math.floor(options.burstWindowMs ?? 300_000));
  const breakOnSevJump = options.severityEscalationBreaksSuppression ?? true;

  const sorted = [...events].sort(
    (a, b) => a.detectedAtMs - b.detectedAtMs || a.eventId.localeCompare(b.eventId),
  );

  const dispatchedClusters: CoalescedAlertCluster[] = [];
  const activeClusterByKey = new Map<string, CoalescedAlertCluster>();
  let totalSuppressedEvents = 0;

  for (const evt of sorted) {
    const key = evt.indicatorKey.trim().toUpperCase() || "UNKNOWN";
    const active = activeClusterByKey.get(key);

    if (!active || evt.detectedAtMs - active.firstDetectedAtMs > burstWindowMs) {
      const fresh: CoalescedAlertCluster = {
        rootEventId: evt.eventId,
        indicatorKey: key,
        effectiveEscalationLevel: evt.escalationLevel,
        firstDetectedAtMs: evt.detectedAtMs,
        lastDetectedAtMs: evt.detectedAtMs,
        affectedRepos: [evt.repositoryId],
        suppressedChildIds: [],
        totalEventCount: 1,
        suppressionBrokenBySeverityJump: false,
      };
      dispatchedClusters.push(fresh);
      activeClusterByKey.set(key, fresh);
      continue;
    }

    const jumpedSeverity = SEV_WEIGHT[evt.escalationLevel] > SEV_WEIGHT[active.effectiveEscalationLevel];
    if (breakOnSevJump && jumpedSeverity) {
      const escalated: CoalescedAlertCluster = {
        rootEventId: evt.eventId,
        indicatorKey: key,
        effectiveEscalationLevel: evt.escalationLevel,
        firstDetectedAtMs: evt.detectedAtMs,
        lastDetectedAtMs: evt.detectedAtMs,
        affectedRepos: Array.from(new Set([...active.affectedRepos, evt.repositoryId])).sort(),
        suppressedChildIds: [],
        totalEventCount: 1,
        suppressionBrokenBySeverityJump: true,
      };
      dispatchedClusters.push(escalated);
      activeClusterByKey.set(key, escalated);
      continue;
    }

    active.lastDetectedAtMs = Math.max(active.lastDetectedAtMs, evt.detectedAtMs);
    if (!active.affectedRepos.includes(evt.repositoryId)) {
      active.affectedRepos.push(evt.repositoryId);
      active.affectedRepos.sort();
    }
    active.suppressedChildIds.push(evt.eventId);
    active.totalEventCount += 1;
    totalSuppressedEvents += 1;
  }

  return {
    dispatchedClusters,
    totalInputEvents: sorted.length,
    totalSuppressedEvents,
  };
}

/**
 * Computes cohort p50/p95 MTTD (Mean Time to Detect) and MTTC (Mean Time to Contain)
 * in minutes and flags active SEV1/SEV2 containment SLA regressions.
 */
export function computeIncidentVelocityStats(
  incidents: readonly IncidentVelocityRecord[],
  nowMs: number = Date.now(),
  options: { sev1ContainSlaMinutes?: number; sev2ContainSlaMinutes?: number } = {},
): IncidentVelocityMetrics {
  const sev1Sla = Math.max(1, options.sev1ContainSlaMinutes ?? 30);
  const sev2Sla = Math.max(1, options.sev2ContainSlaMinutes ?? 120);

  const mttdMins: number[] = [];
  const mttcMins: number[] = [];
  let activeUncontainedCount = 0;
  let activeCriticalBreachCount = 0;

  for (const inc of incidents) {
    if (typeof inc.exposedAtMs === "number" && Number.isFinite(inc.exposedAtMs)) {
      const detectMs = Math.max(0, inc.detectedAtMs - inc.exposedAtMs);
      mttdMins.push(detectMs / 60_000);
    }

    if (typeof inc.containedAtMs === "number" && Number.isFinite(inc.containedAtMs)) {
      const containMs = Math.max(0, inc.containedAtMs - inc.detectedAtMs);
      mttcMins.push(containMs / 60_000);
    } else {
      activeUncontainedCount += 1;
      const elapsedMins = Math.max(0, (nowMs - inc.detectedAtMs) / 60_000);
      if (
        (inc.escalationLevel === "SEV1" && elapsedMins >= sev1Sla) ||
        (inc.escalationLevel === "SEV2" && elapsedMins >= sev2Sla)
      ) {
        activeCriticalBreachCount += 1;
      }
    }
  }

  mttdMins.sort((a, b) => a - b);
  mttcMins.sort((a, b) => a - b);

  const p95MttcMinutes = percentileSortedMinutes(mttcMins, 95);
  const containmentRegressionDetected =
    activeCriticalBreachCount > 0 || (p95MttcMinutes !== null && p95MttcMinutes > sev2Sla);

  return {
    sampleCount: incidents.length,
    mttdSampleCount: mttdMins.length,
    mttcSampleCount: mttcMins.length,
    p50MttdMinutes: percentileSortedMinutes(mttdMins, 50),
    p95MttdMinutes: percentileSortedMinutes(mttdMins, 95),
    p50MttcMinutes: percentileSortedMinutes(mttcMins, 50),
    p95MttcMinutes,
    activeUncontainedCount,
    activeCriticalBreachCount,
    containmentRegressionDetected,
  };
}
