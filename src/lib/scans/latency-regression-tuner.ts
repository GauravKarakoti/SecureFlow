export type ScanLatencyStage = "diffFetchMs" | "llmMs" | "postingMs" | "totalMs";

export const SCAN_LATENCY_STAGES: readonly ScanLatencyStage[] = [
  "diffFetchMs",
  "llmMs",
  "postingMs",
  "totalMs",
];

export interface StageLatencyPercentiles {
  sampleCount: number;
  minMs: number | null;
  p50Ms: number | null;
  p95Ms: number | null;
  p99Ms: number | null;
  maxMs: number | null;
}

export type LatencyRegressionSeverity = "OK" | "WARN" | "CRITICAL" | "INSUFFICIENT_DATA";

export interface StageRegressionInput {
  stage: ScanLatencyStage;
  baselineSamplesMs: readonly number[];
  currentSamplesMs: readonly number[];
  warnP95Ratio?: number;
  criticalP95Ratio?: number;
  warnP99Ratio?: number;
  criticalP99Ratio?: number;
  minBaselineFloorMs?: number;
  minSampleCount?: number;
}

export interface StageRegressionResult {
  stage: ScanLatencyStage;
  severity: LatencyRegressionSeverity;
  baseline: StageLatencyPercentiles;
  current: StageLatencyPercentiles;
  p95Ratio: number | null;
  p99Ratio: number | null;
  reason: string;
}

export interface AdaptiveBudgetInput {
  stage: ScanLatencyStage;
  samplesMs: readonly number[];
  currentBudgetMs: number;
  headroomMultiplier?: number;
  minBudgetMs?: number;
  maxBudgetMs?: number;
  maxStepDeltaRatio?: number;
  minSamplesForTuning?: number;
}

export interface AdaptiveBudgetRecommendation {
  stage: ScanLatencyStage;
  currentBudgetMs: number;
  recommendedBudgetMs: number;
  targetUncappedBudgetMs: number | null;
  changed: boolean;
  direction: "increase" | "decrease" | "hold";
  basisP99Ms: number | null;
  reason: string;
}

function sanitizeSamples(samples: readonly number[]): number[] {
  return samples
    .filter((v) => typeof v === "number" && Number.isFinite(v) && v >= 0)
    .map((v) => Math.round(v))
    .sort((a, b) => a - b);
}

/**
 * Computes linear-interpolated percentile (p in [0, 100]) on a pre-sorted array.
 */
function percentileSorted(sorted: readonly number[], p: number): number | null {
  if (sorted.length === 0) return null;
  if (sorted.length === 1) return sorted[0]!;
  const rank = (Math.min(100, Math.max(0, p)) / 100) * (sorted.length - 1);
  const lowerIdx = Math.floor(rank);
  const upperIdx = Math.ceil(rank);
  const weight = rank - lowerIdx;
  const lower = sorted[lowerIdx]!;
  const upper = sorted[upperIdx]!;
  return Math.round(lower + (upper - lower) * weight);
}

/**
 * Computes min, p50, p95, p99, and max latency percentiles across valid samples.
 */
export function computeLatencyPercentiles(
  samplesMs: readonly number[],
): StageLatencyPercentiles {
  const sorted = sanitizeSamples(samplesMs);
  if (sorted.length === 0) {
    return {
      sampleCount: 0,
      minMs: null,
      p50Ms: null,
      p95Ms: null,
      p99Ms: null,
      maxMs: null,
    };
  }

  return {
    sampleCount: sorted.length,
    minMs: sorted[0]!,
    p50Ms: percentileSorted(sorted, 50),
    p95Ms: percentileSorted(sorted, 95),
    p99Ms: percentileSorted(sorted, 99),
    maxMs: sorted[sorted.length - 1]!,
  };
}

/**
 * Detects p95/p99 latency regressions between a historical baseline and recent
 * scan-stage samples, guarding against sub-millisecond jitter via floor thresholds.
 */
export function detectStageLatencyRegression(
  input: StageRegressionInput,
): StageRegressionResult {
  const baseline = computeLatencyPercentiles(input.baselineSamplesMs);
  const current = computeLatencyPercentiles(input.currentSamplesMs);
  const minSampleCount = Math.max(1, input.minSampleCount ?? 5);
  const warnP95Ratio = input.warnP95Ratio ?? 1.25;
  const criticalP95Ratio = input.criticalP95Ratio ?? 1.5;
  const warnP99Ratio = input.warnP99Ratio ?? 1.35;
  const criticalP99Ratio = input.criticalP99Ratio ?? 1.75;
  const floorMs = Math.max(1, input.minBaselineFloorMs ?? 25);

  if (
    baseline.sampleCount < minSampleCount ||
    current.sampleCount < minSampleCount ||
    baseline.p95Ms === null ||
    current.p95Ms === null ||
    baseline.p99Ms === null ||
    current.p99Ms === null
  ) {
    return {
      stage: input.stage,
      severity: "INSUFFICIENT_DATA",
      baseline,
      current,
      p95Ratio: null,
      p99Ratio: null,
      reason: `Need at least ${minSampleCount} valid samples in both baseline (${baseline.sampleCount}) and current (${current.sampleCount}) windows.`,
    };
  }

  const p95Ratio = Number((current.p95Ms / Math.max(floorMs, baseline.p95Ms)).toFixed(3));
  const p99Ratio = Number((current.p99Ms / Math.max(floorMs, baseline.p99Ms)).toFixed(3));

  if (p95Ratio >= criticalP95Ratio || p99Ratio >= criticalP99Ratio) {
    return {
      stage: input.stage,
      severity: "CRITICAL",
      baseline,
      current,
      p95Ratio,
      p99Ratio,
      reason: `${input.stage} critical latency regression: p95=${current.p95Ms}ms (${p95Ratio}x), p99=${current.p99Ms}ms (${p99Ratio}x).`,
    };
  }

  if (p95Ratio >= warnP95Ratio || p99Ratio >= warnP99Ratio) {
    return {
      stage: input.stage,
      severity: "WARN",
      baseline,
      current,
      p95Ratio,
      p99Ratio,
      reason: `${input.stage} elevated latency drift: p95=${current.p95Ms}ms (${p95Ratio}x), p99=${current.p99Ms}ms (${p99Ratio}x).`,
    };
  }

  return {
    stage: input.stage,
    severity: "OK",
    baseline,
    current,
    p95Ratio,
    p99Ratio,
    reason: `${input.stage} latency within SLA bounds (p95Ratio=${p95Ratio}x, p99Ratio=${p99Ratio}x).`,
  };
}

/**
 * Recommends an adaptive stage timeout budget derived from observed p99 latency
 * with safety headroom, hard min/max bounds, and damped step transitions.
 */
export function tuneAdaptiveStageBudget(
  input: AdaptiveBudgetInput,
): AdaptiveBudgetRecommendation {
  const currentBudgetMs = Math.max(1, Math.round(input.currentBudgetMs));
  const headroomMultiplier = input.headroomMultiplier ?? 1.25;
  const minBudgetMs = Math.max(100, Math.round(input.minBudgetMs ?? 1_000));
  const maxBudgetMs = Math.max(minBudgetMs, Math.round(input.maxBudgetMs ?? 180_000));
  const maxStepDeltaRatio = Math.min(1, Math.max(0.05, input.maxStepDeltaRatio ?? 0.5));
  const minSamplesForTuning = Math.max(1, input.minSamplesForTuning ?? 5);

  const stats = computeLatencyPercentiles(input.samplesMs);
  if (stats.sampleCount < minSamplesForTuning || stats.p99Ms === null) {
    return {
      stage: input.stage,
      currentBudgetMs,
      recommendedBudgetMs: currentBudgetMs,
      targetUncappedBudgetMs: null,
      changed: false,
      direction: "hold",
      basisP99Ms: stats.p99Ms,
      reason: `Insufficient samples (${stats.sampleCount}/${minSamplesForTuning}) to adjust ${input.stage} budget.`,
    };
  }

  const targetUncappedBudgetMs = Math.round(stats.p99Ms * headroomMultiplier);
  const clampedTarget = Math.min(maxBudgetMs, Math.max(minBudgetMs, targetUncappedBudgetMs));

  const maxStep = Math.max(1, Math.round(currentBudgetMs * maxStepDeltaRatio));
  const minAllowed = Math.max(minBudgetMs, currentBudgetMs - maxStep);
  const maxAllowed = Math.min(maxBudgetMs, currentBudgetMs + maxStep);

  const recommendedBudgetMs = Math.min(maxAllowed, Math.max(minAllowed, clampedTarget));
  const direction =
    recommendedBudgetMs > currentBudgetMs
      ? "increase"
      : recommendedBudgetMs < currentBudgetMs
        ? "decrease"
        : "hold";

  return {
    stage: input.stage,
    currentBudgetMs,
    recommendedBudgetMs,
    targetUncappedBudgetMs,
    changed: recommendedBudgetMs !== currentBudgetMs,
    direction,
    basisP99Ms: stats.p99Ms,
    reason:
      direction === "hold"
        ? `${input.stage} budget (${currentBudgetMs}ms) already matches observed p99 (${stats.p99Ms}ms).`
        : `${input.stage} budget ${direction}d from ${currentBudgetMs}ms to ${recommendedBudgetMs}ms (p99=${stats.p99Ms}ms).`,
  };
}
