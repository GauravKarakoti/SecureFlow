import {
  SCAN_LATENCY_STAGES,
  detectStageLatencyRegression,
  tuneAdaptiveStageBudget,
  type AdaptiveBudgetRecommendation,
  type ScanLatencyStage,
  type StageRegressionResult,
} from "./latency-regression-tuner";

export interface ScanStageTimings {
  diffFetchMs?: number | null;
  llmMs?: number | null;
  postingMs?: number | null;
  totalMs?: number | null;
}

function normalizeDuration(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return null;
  }
  return Math.round(value);
}

/**
 * Extracts validated stage durations from either `scan.stageTimings` or
 * `scan.gateConfig.stageTimings`. Returns null when no timing is recorded.
 */
export function extractStageTimings(
  scan:
    | {
        stageTimings?: unknown;
        gateConfig?: unknown;
      }
    | null
    | undefined,
): ScanStageTimings | null {
  if (!scan || typeof scan !== "object") return null;

  const gateConfig =
    scan.gateConfig && typeof scan.gateConfig === "object"
      ? (scan.gateConfig as Record<string, unknown>)
      : null;

  const raw =
    scan.stageTimings && typeof scan.stageTimings === "object"
      ? (scan.stageTimings as Record<string, unknown>)
      : gateConfig?.stageTimings && typeof gateConfig.stageTimings === "object"
        ? (gateConfig.stageTimings as Record<string, unknown>)
        : null;

  if (!raw) return null;

  const diffFetchMs = normalizeDuration(raw.diffFetchMs);
  const llmMs = normalizeDuration(raw.llmMs);
  const postingMs = normalizeDuration(raw.postingMs);
  const totalMs = normalizeDuration(raw.totalMs);

  if (diffFetchMs === null && llmMs === null && postingMs === null && totalMs === null) {
    return null;
  }

  return {
    ...(diffFetchMs !== null ? { diffFetchMs } : {}),
    ...(llmMs !== null ? { llmMs } : {}),
    ...(postingMs !== null ? { postingMs } : {}),
    ...(totalMs !== null ? { totalMs } : {}),
  };
}

/**
 * Formats millisecond durations concisely for UI badges (`420ms`, `2.4s`, `1m 5s`).
 */
export function formatStageDuration(ms: number | null | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) {
    return "—";
  }
  if (ms < 1000) {
    return `${Math.round(ms)}ms`;
  }
  const totalSeconds = ms / 1000;
  if (totalSeconds < 60) {
    return `${totalSeconds.toFixed(1)}s`;
  }
  const minutes = Math.floor(totalSeconds / 60);
  const remainingSeconds = Math.round(totalSeconds % 60);
  return `${minutes}m ${remainingSeconds}s`;
}

export interface StageSuiteEvaluation {
  regressions: Record<ScanLatencyStage, StageRegressionResult>;
  budgets: Record<ScanLatencyStage, AdaptiveBudgetRecommendation>;
  hasRegression: boolean;
}

const DEFAULT_STAGE_BUDGETS_MS: Record<ScanLatencyStage, number> = {
  diffFetchMs: 5_000,
  llmMs: 45_000,
  postingMs: 5_000,
  totalMs: 60_000,
};

/**
 * Evaluates baseline vs current scan batches across all stages to detect
 * p95/p99 latency regressions and recommend damped adaptive stage budgets.
 */
export function analyzeStageTimingsSuite(
  currentScans: ReadonlyArray<{ stageTimings?: unknown; gateConfig?: unknown } | null | undefined>,
  baselineScans: ReadonlyArray<
    { stageTimings?: unknown; gateConfig?: unknown } | null | undefined
  > = [],
  currentBudgets: Partial<Record<ScanLatencyStage, number>> = {},
): StageSuiteEvaluation {
  const collectStage = (
    scans: ReadonlyArray<{ stageTimings?: unknown; gateConfig?: unknown } | null | undefined>,
    stage: ScanLatencyStage,
  ): number[] => {
    const out: number[] = [];
    for (const scan of scans) {
      const timings = extractStageTimings(scan);
      const val = timings?.[stage];
      if (typeof val === "number" && Number.isFinite(val) && val >= 0) {
        out.push(val);
      }
    }
    return out;
  };

  const regressions = {} as Record<ScanLatencyStage, StageRegressionResult>;
  const budgets = {} as Record<ScanLatencyStage, AdaptiveBudgetRecommendation>;
  let hasRegression = false;

  for (const stage of SCAN_LATENCY_STAGES) {
    const currentSamplesMs = collectStage(currentScans, stage);
    const baselineSamplesMs = collectStage(baselineScans, stage);
    const regression = detectStageLatencyRegression({
      stage,
      baselineSamplesMs,
      currentSamplesMs,
    });
    if (regression.severity === "WARN" || regression.severity === "CRITICAL") {
      hasRegression = true;
    }
    regressions[stage] = regression;
    budgets[stage] = tuneAdaptiveStageBudget({
      stage,
      samplesMs: currentSamplesMs,
      currentBudgetMs: currentBudgets[stage] ?? DEFAULT_STAGE_BUDGETS_MS[stage],
    });
  }

  return { regressions, budgets, hasRegression };
}

/**
 * Checks whether a single scan's extracted stage durations stay within the
 * configured adaptive budgets.
 */
export function isStageTimingWithinBudget(
  scan: { stageTimings?: unknown; gateConfig?: unknown } | null | undefined,
  budgets: Partial<Record<ScanLatencyStage, number>> = DEFAULT_STAGE_BUDGETS_MS,
): { withinBudget: boolean; exceededStages: ScanLatencyStage[] } {
  const timings = extractStageTimings(scan);
  if (!timings) {
    return { withinBudget: true, exceededStages: [] };
  }
  const exceededStages: ScanLatencyStage[] = [];
  for (const stage of SCAN_LATENCY_STAGES) {
    const observed = timings[stage];
    const limit = budgets[stage] ?? DEFAULT_STAGE_BUDGETS_MS[stage];
    if (typeof observed === "number" && observed > limit) {
      exceededStages.push(stage);
    }
  }
  return {
    withinBudget: exceededStages.length === 0,
    exceededStages,
  };
}
