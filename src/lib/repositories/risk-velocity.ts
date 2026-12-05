/**
 * Deterministic MTTR Percentile & Risk Burn-Down Velocity Calculator (#2380)
 */

export type RiskVelocityTrend = "IMPROVING" | "STABLE" | "DEGRADING";

export interface MttrPercentilesMs {
  p50: number | null;
  p90: number | null;
  p99: number | null;
  sampleCount: number;
}

export interface VelocityFindingRecord {
  severity: string;
  createdAt: Date | string;
  resolvedAt?: Date | string | null;
}

export interface RiskVelocityReport {
  windowDays: number;
  inflowCount: number;
  resolvedCount: number;
  netRiskDelta: number;
  burnDownRatio: number;
  trend: RiskVelocityTrend;
  mttrPercentilesMs: MttrPercentilesMs;
}

const SEVERITY_RISK_POINTS: Record<string, number> = {
  CRITICAL: 15,
  HIGH: 8,
  MEDIUM: 3,
  LOW: 1,
  INFO: 0,
};

function riskPoints(severity: string): number {
  return SEVERITY_RISK_POINTS[severity.trim().toUpperCase()] ?? 3;
}

/**
 * Compute linear-interpolated percentile from a sorted ascending array of non-negative numbers.
 */
export function computePercentile(sortedAsc: readonly number[], percentile: number): number | null {
  if (sortedAsc.length === 0) return null;
  if (sortedAsc.length === 1) return sortedAsc[0]!;
  const p = Math.min(100, Math.max(0, percentile)) / 100;
  const idx = p * (sortedAsc.length - 1);
  const lower = Math.floor(idx);
  const upper = Math.ceil(idx);
  if (lower === upper) return sortedAsc[lower]!;
  const weight = idx - lower;
  return Math.round(sortedAsc[lower]! * (1 - weight) + sortedAsc[upper]! * weight);
}

/**
 * Compute p50, p90, and p99 MTTR durations (in ms).
 */
export function computeMttrPercentiles(durationsMs: readonly number[]): MttrPercentilesMs {
  const valid = durationsMs
    .filter((d) => typeof d === "number" && Number.isFinite(d) && d >= 0)
    .sort((a, b) => a - b);

  return {
    p50: computePercentile(valid, 50),
    p90: computePercentile(valid, 90),
    p99: computePercentile(valid, 99),
    sampleCount: valid.length,
  };
}

/**
 * Calculate finding inflow vs resolution burn-down velocity and MTTR percentiles over a window.
 */
export function calculateRiskVelocity(
  records: readonly VelocityFindingRecord[],
  options: { windowDays?: number; now?: Date } = {},
): RiskVelocityReport {
  const windowDays = Math.max(1, Math.floor(options.windowDays ?? 30));
  const now = options.now ?? new Date();
  const windowStartMs = now.getTime() - windowDays * 24 * 60 * 60 * 1000;

  let inflowCount = 0;
  let resolvedCount = 0;
  let inflowPoints = 0;
  let resolvedPoints = 0;
  const mttrDurations: number[] = [];

  for (const r of records) {
    const createdMs = new Date(r.createdAt).getTime();
    const pts = riskPoints(r.severity);

    if (!Number.isNaN(createdMs) && createdMs >= windowStartMs && createdMs <= now.getTime()) {
      inflowCount++;
      inflowPoints += pts;
    }

    if (r.resolvedAt) {
      const resolvedMs = new Date(r.resolvedAt).getTime();
      if (!Number.isNaN(resolvedMs) && resolvedMs >= windowStartMs && resolvedMs <= now.getTime()) {
        resolvedCount++;
        resolvedPoints += pts;
        if (!Number.isNaN(createdMs) && resolvedMs >= createdMs) {
          mttrDurations.push(resolvedMs - createdMs);
        }
      }
    }
  }

  const netRiskDelta = inflowPoints - resolvedPoints;
  const burnDownRatio =
    inflowPoints === 0
      ? resolvedPoints > 0
        ? 2
        : 1
      : Math.round((resolvedPoints / inflowPoints) * 100) / 100;

  let trend: RiskVelocityTrend = "STABLE";
  if (netRiskDelta < 0) {
    trend = "IMPROVING";
  } else if (netRiskDelta > 0) {
    trend = "DEGRADING";
  }

  return {
    windowDays,
    inflowCount,
    resolvedCount,
    netRiskDelta,
    burnDownRatio,
    trend,
    mttrPercentilesMs: computeMttrPercentiles(mttrDurations),
  };
}
