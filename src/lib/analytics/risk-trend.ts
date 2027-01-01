/**
 * UTC time-series risk-trend aggregator & MTTR velocity calculator (#2792).
 */

export interface RiskTrendFindingInput {
  severity: string;
  createdAt: Date | string;
  resolvedAt?: Date | string | null;
}

export interface DailyRiskBucket {
  date: string; // YYYY-MM-DD in UTC
  critical: number;
  high: number;
  medium: number;
  low: number;
  opened: number;
  resolved: number;
  netDelta: number;
  rolling7dAvgOpened: number;
}

export type MttrBySeverity = Record<"CRITICAL" | "HIGH" | "MEDIUM" | "LOW", number | null>;

function toUtcDateKey(d: Date): string {
  return d.toISOString().slice(0, 10);
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function bucketRiskTrendUtc(input: {
  findings: readonly RiskTrendFindingInput[];
  endDate: Date;
  days: number;
}): DailyRiskBucket[] {
  const days = Math.max(1, Math.min(365, Math.floor(input.days)));
  const endUtcMs = Date.UTC(
    input.endDate.getUTCFullYear(),
    input.endDate.getUTCMonth(),
    input.endDate.getUTCDate(),
  );
  const startUtcMs = endUtcMs - (days - 1) * 86_400_000;

  const bucketMap = new Map<string, DailyRiskBucket>();
  const orderedKeys: string[] = [];

  for (let i = 0; i < days; i++) {
    const key = toUtcDateKey(new Date(startUtcMs + i * 86_400_000));
    orderedKeys.push(key);
    bucketMap.set(key, {
      date: key,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      opened: 0,
      resolved: 0,
      netDelta: 0,
      rolling7dAvgOpened: 0,
    });
  }

  for (const f of input.findings) {
    const created = new Date(f.createdAt);
    if (!Number.isNaN(created.getTime())) {
      const cKey = toUtcDateKey(created);
      const bucket = bucketMap.get(cKey);
      if (bucket) {
        bucket.opened += 1;
        const sev = f.severity.trim().toUpperCase();
        if (sev === "CRITICAL") bucket.critical += 1;
        else if (sev === "HIGH") bucket.high += 1;
        else if (sev === "MEDIUM") bucket.medium += 1;
        else if (sev === "LOW") bucket.low += 1;
      }
    }

    if (f.resolvedAt) {
      const resolved = new Date(f.resolvedAt);
      if (!Number.isNaN(resolved.getTime())) {
        const rKey = toUtcDateKey(resolved);
        const bucket = bucketMap.get(rKey);
        if (bucket) {
          bucket.resolved += 1;
        }
      }
    }
  }

  const buckets = orderedKeys.map((k) => bucketMap.get(k)!);
  for (let i = 0; i < buckets.length; i++) {
    const b = buckets[i]!;
    b.netDelta = b.opened - b.resolved;
    const windowStart = Math.max(0, i - 6);
    let sum = 0;
    for (let j = windowStart; j <= i; j++) {
      sum += buckets[j]!.opened;
    }
    b.rolling7dAvgOpened = round2(sum / (i - windowStart + 1));
  }

  return buckets;
}

export function calculatePerSeverityMttrHours(
  findings: readonly RiskTrendFindingInput[],
): MttrBySeverity {
  const sums: Record<keyof MttrBySeverity, { totalHours: number; count: number }> = {
    CRITICAL: { totalHours: 0, count: 0 },
    HIGH: { totalHours: 0, count: 0 },
    MEDIUM: { totalHours: 0, count: 0 },
    LOW: { totalHours: 0, count: 0 },
  };

  for (const f of findings) {
    if (!f.resolvedAt) continue;
    const sev = f.severity.trim().toUpperCase() as keyof MttrBySeverity;
    if (!(sev in sums)) continue;

    const createdMs = new Date(f.createdAt).getTime();
    const resolvedMs = new Date(f.resolvedAt).getTime();
    if (!Number.isFinite(createdMs) || !Number.isFinite(resolvedMs) || resolvedMs < createdMs) {
      continue;
    }
    sums[sev].totalHours += (resolvedMs - createdMs) / 3_600_000;
    sums[sev].count += 1;
  }

  return {
    CRITICAL:
      sums.CRITICAL.count > 0 ? round2(sums.CRITICAL.totalHours / sums.CRITICAL.count) : null,
    HIGH: sums.HIGH.count > 0 ? round2(sums.HIGH.totalHours / sums.HIGH.count) : null,
    MEDIUM: sums.MEDIUM.count > 0 ? round2(sums.MEDIUM.totalHours / sums.MEDIUM.count) : null,
    LOW: sums.LOW.count > 0 ? round2(sums.LOW.totalHours / sums.LOW.count) : null,
  };
}

export function summarizeSeverityTrendVelocity(
  points: ReadonlyArray<{
    critical?: number;
    high?: number;
    medium?: number;
    low?: number;
  }>,
): { totalFindings: number; averageDailyFindings: number } {
  if (points.length === 0) {
    return { totalFindings: 0, averageDailyFindings: 0 };
  }
  const totalFindings = points.reduce(
    (sum, p) => sum + (p.critical ?? 0) + (p.high ?? 0) + (p.medium ?? 0) + (p.low ?? 0),
    0,
  );
  return {
    totalFindings,
    averageDailyFindings: round2(totalFindings / points.length),
  };
}

import {
  computeEwmaRiskVelocity,
  type EwmaVelocityCurveResult,
} from "./cohort-ewma-guard";

/**
 * Generates UTC daily buckets paired with an EWMA smoothed velocity curve to
 * damp weekend/sparse-bucket oscillations (#3392).
 */
export function summarizeSmoothedRiskTrend(
  input: {
    findings: readonly RiskTrendFindingInput[];
    days?: number;
    endDate?: Date;
  },
  alpha = 0.3,
): {
  buckets: DailyRiskTrendPoint[];
  ewma: EwmaVelocityCurveResult;
} {
  const buckets = bucketRiskTrendUtc(input);
  const ewma = computeEwmaRiskVelocity(
    buckets.map((b) => b.opened),
    alpha,
  );
  return { buckets, ewma };
}
