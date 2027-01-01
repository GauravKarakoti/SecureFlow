export interface EwmaVelocityCurveResult {
  alpha: number;
  smoothedSeries: number[];
  latestEwma: number;
  peakEwma: number;
}

export interface StableHotspotTrendResult {
  direction: "up" | "down" | "flat";
  change: number;
  percentage: number;
  rawPercentage: number;
  supportCount: number;
  lowConfidence: boolean;
  reason?: "INSUFFICIENT_SUPPORT" | "BELOW_MIN_DELTA_PCT";
}

export interface CohortMetricEntry {
  baseline?: number;
  current?: number;
}

export interface CohortSurvivorshipEvaluation {
  matchedRepoIds: string[];
  churnedRepoIds: string[];
  newlyOnboardedRepoIds: string[];
  churnRatio: number;
  survivorshipBiasWarning: boolean;
  rawBaselineAvg: number | null;
  rawCurrentAvg: number | null;
  matchedBaselineAvg: number | null;
  matchedCurrentAvg: number | null;
  rawDelta: number | null;
  matchedDelta: number | null;
}

function roundTwo(value: number): number {
  return Math.round(value * 100) / 100;
}

function clampEwmaAlpha(rawAlpha: number): number {
  if (typeof rawAlpha !== "number" || !Number.isFinite(rawAlpha) || rawAlpha <= 0) {
    return 0.3;
  }
  return Math.min(1, rawAlpha);
}

/**
 * Computes an Exponentially Weighted Moving Average (EWMA) across a daily
 * finding/risk velocity series, smoothing sparse zero-bucket weekend noise.
 */
export function computeEwmaRiskVelocity(
  dailySeries: readonly number[],
  alpha = 0.3,
): EwmaVelocityCurveResult {
  const safeAlpha = clampEwmaAlpha(alpha);
  if (dailySeries.length === 0) {
    return {
      alpha: safeAlpha,
      smoothedSeries: [],
      latestEwma: 0,
      peakEwma: 0,
    };
  }

  const sanitized = dailySeries.map((v) =>
    typeof v === "number" && Number.isFinite(v) ? Math.max(0, v) : 0,
  );

  const smoothedSeries: number[] = [];
  let current = sanitized[0]!;
  smoothedSeries.push(roundTwo(current));
  let peakEwma = roundTwo(current);

  for (let i = 1; i < sanitized.length; i += 1) {
    current = safeAlpha * sanitized[i]! + (1 - safeAlpha) * current;
    const rounded = roundTwo(current);
    smoothedSeries.push(rounded);
    if (rounded > peakEwma) {
      peakEwma = rounded;
    }
  }

  return {
    alpha: safeAlpha,
    smoothedSeries,
    latestEwma: smoothedSeries[smoothedSeries.length - 1]!,
    peakEwma,
  };
}

/**
 * Classifies period-over-period hotspot trends while suppressing false-alarm
 * `+100%` spikes when total finding support falls below `minSupportThreshold`.
 */
export function classifyStableHotspotTrend(
  previousCount: number,
  currentCount: number,
  options: { minSupportThreshold?: number; minDeltaPct?: number } = {},
): StableHotspotTrendResult {
  const prev =
    typeof previousCount === "number" && Number.isFinite(previousCount)
      ? Math.max(0, Math.round(previousCount))
      : 0;
  const curr =
    typeof currentCount === "number" && Number.isFinite(currentCount)
      ? Math.max(0, Math.round(currentCount))
      : 0;

  const minSupport = Math.max(1, Math.floor(options.minSupportThreshold ?? 5));
  const minDeltaPct = Math.max(0, options.minDeltaPct ?? 15);
  const supportCount = prev + curr;
  const change = curr - prev;

  const rawPercentage =
    prev === 0 ? (curr > 0 ? 100 : 0) : Math.round((Math.abs(change) / prev) * 100);

  if (supportCount < minSupport) {
    return {
      direction: "flat",
      change,
      percentage: 0,
      rawPercentage,
      supportCount,
      lowConfidence: true,
      reason: "INSUFFICIENT_SUPPORT",
    };
  }

  if (change === 0 || rawPercentage < minDeltaPct) {
    return {
      direction: "flat",
      change,
      percentage: rawPercentage,
      rawPercentage,
      supportCount,
      lowConfidence: false,
      reason: rawPercentage < minDeltaPct && change !== 0 ? "BELOW_MIN_DELTA_PCT" : undefined,
    };
  }

  return {
    direction: change > 0 ? "up" : "down",
    change,
    percentage: rawPercentage,
    rawPercentage,
    supportCount,
    lowConfidence: false,
  };
}

function extractRepoIds(list: ReadonlyArray<{ id: string } | string>): string[] {
  const ids: string[] = [];
  const seen = new Set<string>();
  for (const item of list) {
    const id = (typeof item === "string" ? item : item.id).trim();
    if (id && !seen.has(id)) {
      seen.add(id);
      ids.push(id);
    }
  }
  return ids;
}

function computeAverage(values: readonly number[]): number | null {
  if (values.length === 0) return null;
  const sum = values.reduce((acc, v) => acc + v, 0);
  return roundTwo(sum / values.length);
}

/**
 * Audits cohort denominator drift across baseline vs current observation
 * windows, isolating true matched-cohort movement from repository churn.
 */
export function evaluateCohortSurvivorshipBias(input: {
  baselineRepos: ReadonlyArray<{ id: string } | string>;
  currentRepos: ReadonlyArray<{ id: string } | string>;
  metricValues: Readonly<Record<string, CohortMetricEntry>>;
  churnWarningRatio?: number;
}): CohortSurvivorshipEvaluation {
  const churnWarningRatio = Math.min(1, Math.max(0, input.churnWarningRatio ?? 0.15));
  const baselineIds = extractRepoIds(input.baselineRepos);
  const currentIds = extractRepoIds(input.currentRepos);

  const baselineSet = new Set(baselineIds);
  const currentSet = new Set(currentIds);

  const matchedRepoIds = baselineIds.filter((id) => currentSet.has(id));
  const churnedRepoIds = baselineIds.filter((id) => !currentSet.has(id));
  const newlyOnboardedRepoIds = currentIds.filter((id) => !baselineSet.has(id));

  const rawBaselineVals = baselineIds
    .map((id) => input.metricValues[id]?.baseline)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  const rawCurrentVals = currentIds
    .map((id) => input.metricValues[id]?.current)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));

  const matchedBaselineVals = matchedRepoIds
    .map((id) => input.metricValues[id]?.baseline)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  const matchedCurrentVals = matchedRepoIds
    .map((id) => input.metricValues[id]?.current)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));

  const rawBaselineAvg = computeAverage(rawBaselineVals);
  const rawCurrentAvg = computeAverage(rawCurrentVals);
  const matchedBaselineAvg = computeAverage(matchedBaselineVals);
  const matchedCurrentAvg = computeAverage(matchedCurrentVals);

  const churnRatio =
    baselineIds.length === 0 ? 0 : roundTwo(churnedRepoIds.length / baselineIds.length);
  const survivorshipBiasWarning = churnRatio > churnWarningRatio;

  return {
    matchedRepoIds,
    churnedRepoIds,
    newlyOnboardedRepoIds,
    churnRatio,
    survivorshipBiasWarning,
    rawBaselineAvg,
    rawCurrentAvg,
    matchedBaselineAvg,
    matchedCurrentAvg,
    rawDelta:
      rawBaselineAvg !== null && rawCurrentAvg !== null
        ? roundTwo(rawCurrentAvg - rawBaselineAvg)
        : null,
    matchedDelta:
      matchedBaselineAvg !== null && matchedCurrentAvg !== null
        ? roundTwo(matchedCurrentAvg - matchedBaselineAvg)
        : null,
  };
}
