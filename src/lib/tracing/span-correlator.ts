import type { SpanSamplingBudgetGuard } from "./traceparent-sampling-guard";

export const DEFAULT_SCAN_STAGE_ORDER = [
  "fetch-diff",
  "deterministic-rules",
  "taint-precheck",
  "llm-review",
] as const;

export const DEFAULT_STAGE_LATENCY_BUDGETS_MS: Record<string, number> = {
  "fetch-diff": 1500,
  "deterministic-rules": 2000,
  "taint-precheck": 1500,
  "llm-review": 8000,
};

export interface ScanStageSpanRecord {
  scanId: string;
  traceId: string;
  stage: string;
  durationMs: number;
  status?: "OK" | "ERROR";
}

export interface CorrelatedScanTrace {
  scanId: string;
  traceId: string;
  totalDurationMs: number;
  stageDurationsMs: Record<string, number>;
  bottleneckStage: string | null;
  hasErrors: boolean;
  missingStages: string[];
}

export interface StageLatencyMetrics {
  stage: string;
  sampleCount: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  maxMs: number;
  budgetMs: number | null;
  budgetBreached: boolean;
}

export interface ScanSpanCorrelationReport {
  traces: CorrelatedScanTrace[];
  stageMetrics: StageLatencyMetrics[];
  breachedStages: string[];
  overallBottleneckStage: string | null;
}

export function computePercentileMs(sortedValues: readonly number[], percentile: number): number {
  if (sortedValues.length === 0) return 0;
  const clamped = Math.min(100, Math.max(0, percentile));
  const index = Math.ceil((clamped / 100) * sortedValues.length) - 1;
  return sortedValues[Math.max(0, Math.min(sortedValues.length - 1, index))]!;
}

/**
 * Correlates scan-pipeline child spans by `(scanId, traceId)` and computes
 * per-stage p50/p95/p99 latencies, bottleneck stages, and tail-latency budget
 * violations.
 */
export function correlateScanStageSpans(
  spans: readonly ScanStageSpanRecord[],
  options: {
    budgetsMs?: Record<string, number>;
    expectedStages?: readonly string[];
  } = {},
): ScanSpanCorrelationReport {
  const budgetsMs = { ...DEFAULT_STAGE_LATENCY_BUDGETS_MS, ...(options.budgetsMs ?? {}) };
  const expectedStages = options.expectedStages ?? DEFAULT_SCAN_STAGE_ORDER;

  const byTrace = new Map<
    string,
    {
      scanId: string;
      traceId: string;
      stageDurationsMs: Record<string, number>;
      hasErrors: boolean;
    }
  >();
  const durationsByStage = new Map<string, number[]>();

  for (const span of spans) {
    if (!span.scanId || !span.traceId || !span.stage) continue;
    const duration = Number.isFinite(span.durationMs) && span.durationMs >= 0 ? span.durationMs : 0;

    const traceKey = `${span.scanId}\0${span.traceId}`;
    let entry = byTrace.get(traceKey);
    if (!entry) {
      entry = {
        scanId: span.scanId,
        traceId: span.traceId,
        stageDurationsMs: {},
        hasErrors: false,
      };
      byTrace.set(traceKey, entry);
    }

    entry.stageDurationsMs[span.stage] = (entry.stageDurationsMs[span.stage] ?? 0) + duration;
    if (span.status === "ERROR") {
      entry.hasErrors = true;
    }

    const stageList = durationsByStage.get(span.stage) ?? [];
    stageList.push(duration);
    durationsByStage.set(span.stage, stageList);
  }

  const traces: CorrelatedScanTrace[] = [];
  for (const entry of byTrace.values()) {
    let totalDurationMs = 0;
    let bottleneckStage: string | null = null;
    let maxStageDuration = -1;

    for (const [stage, dur] of Object.entries(entry.stageDurationsMs)) {
      totalDurationMs += dur;
      if (dur > maxStageDuration) {
        maxStageDuration = dur;
        bottleneckStage = stage;
      }
    }

    const missingStages = expectedStages.filter(
      (s) => entry.stageDurationsMs[s] === undefined,
    );

    traces.push({
      scanId: entry.scanId,
      traceId: entry.traceId,
      totalDurationMs,
      stageDurationsMs: entry.stageDurationsMs,
      bottleneckStage,
      hasErrors: entry.hasErrors,
      missingStages,
    });
  }

  const stageMetrics: StageLatencyMetrics[] = [];
  const breachedStages: string[] = [];
  let overallBottleneckStage: string | null = null;
  let highestP95 = -1;

  for (const [stage, raw] of durationsByStage.entries()) {
    const sorted = [...raw].sort((a, b) => a - b);
    const p50Ms = computePercentileMs(sorted, 50);
    const p95Ms = computePercentileMs(sorted, 95);
    const p99Ms = computePercentileMs(sorted, 99);
    const maxMs = sorted[sorted.length - 1] ?? 0;
    const budgetMs = typeof budgetsMs[stage] === "number" ? budgetsMs[stage] : null;
    const budgetBreached = budgetMs !== null && p95Ms > budgetMs;

    if (budgetBreached) {
      breachedStages.push(stage);
    }
    if (p95Ms > highestP95) {
      highestP95 = p95Ms;
      overallBottleneckStage = stage;
    }

    stageMetrics.push({
      stage,
      sampleCount: sorted.length,
      p50Ms,
      p95Ms,
      p99Ms,
      maxMs,
      budgetMs,
      budgetBreached,
    });
  }

  stageMetrics.sort((a, b) => b.p95Ms - a.p95Ms || a.stage.localeCompare(b.stage));
  breachedStages.sort();

  return {
    traces,
    stageMetrics,
    breachedStages,
    overallBottleneckStage,
  };
}

export function correlateSpansWithSamplingBudget(
  spans: readonly ScanStageSpanRecord[],
  guard: SpanSamplingBudgetGuard,
  options: {
    budgetsMs?: Record<string, number>;
    expectedStages?: readonly string[];
    nowMs?: number;
  } = {},
): {
  report: ScanSpanCorrelationReport;
  droppedNormalSpanCount: number;
  forceSampledErrorSpanCount: number;
} {
  const kept: ScanStageSpanRecord[] = [];
  let droppedNormalSpanCount = 0;
  let forceSampledErrorSpanCount = 0;

  for (const span of spans) {
    const isError = span.status === "ERROR";
    const decision = guard.shouldSampleSpan(isError, options.nowMs);
    if (decision.sampled) {
      kept.push(span);
      if (decision.reason === "ERROR_SPAN_FORCE_SAMPLED") {
        forceSampledErrorSpanCount += 1;
      }
    } else {
      droppedNormalSpanCount += 1;
    }
  }

  return {
    report: correlateScanStageSpans(kept, {
      budgetsMs: options.budgetsMs,
      expectedStages: options.expectedStages,
    }),
    droppedNormalSpanCount,
    forceSampledErrorSpanCount,
  };
}

import {
  normalizeW3cTraceState,
  type NormalizeW3cTraceStateResult,
} from "./tracestate-pii-guard";

export function correlateSpansWithTraceState(
  spans: readonly ScanStageSpanRecord[],
  options: {
    traceStateHeader?: string | null;
    secureflowVendorEntry?: string;
    maxTraceStateBytes?: number;
    budgetsMs?: Record<string, number>;
    expectedStages?: readonly string[];
  } = {},
): {
  report: ScanSpanCorrelationReport;
  traceState: NormalizeW3cTraceStateResult;
} {
  const traceState = normalizeW3cTraceState(
    options.traceStateHeader,
    options.secureflowVendorEntry,
    options.maxTraceStateBytes,
  );
  const report = correlateScanStageSpans(spans, {
    budgetsMs: options.budgetsMs,
    expectedStages: options.expectedStages,
  });
  return { report, traceState };
}
