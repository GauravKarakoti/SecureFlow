/**
 * Pure telemetry formatting & aggregation helpers for per-scan timing and token usage (#2544).
 *
 * Guarantees:
 * - Missing/unreported provider usage stays `null` and renders as `"Unknown"`, never `0`.
 * - Code snippets, prompts, and file diffs are never stored or accepted in telemetry structs.
 */

import { computeLatencyPercentiles } from "./latency-regression-tuner";

export interface NormalizedTokenUsage {
  promptTokens: number | null;
  completionTokens: number | null;
  totalTokens: number | null;
}

export interface RawTokenUsageInput {
  promptTokens?: number | null;
  completionTokens?: number | null;
  totalTokens?: number | null;
  reported?: boolean;
}

export interface ScanTelemetryRecord {
  startedAt?: Date | string | null;
  completedAt?: Date | string | null;
  durationMs?: number | null;
  promptTokens?: number | null;
  completionTokens?: number | null;
  totalTokens?: number | null;
}

export interface AggregatedScanTelemetry {
  totalScans: number;
  scansWithDuration: number;
  avgDurationMs: number | null;
  p95DurationMs: number | null;
  p99DurationMs: number | null;
  scansWithTokenUsage: number;
  totalPromptTokens: number | null;
  totalCompletionTokens: number | null;
  totalTokens: number | null;
}

function toValidDate(value: Date | string | null | undefined): Date | null {
  if (!value) return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function toNonNegativeInt(value: number | null | undefined): number | null {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return null;
  }
  return Math.round(value);
}

/**
 * Compute elapsed scan duration in milliseconds from start and end timestamps.
 * Returns `null` when either timestamp is absent or invalid.
 */
export function computeScanDurationMs(
  startedAt: Date | string | null | undefined,
  completedAt: Date | string | null | undefined,
): number | null {
  const start = toValidDate(startedAt);
  const end = toValidDate(completedAt);
  if (!start || !end) return null;
  const diff = end.getTime() - start.getTime();
  return diff >= 0 ? Math.round(diff) : null;
}

/**
 * Normalize provider-reported LLM token usage into nullable integer columns.
 * Never persists code content or prompt strings, and preserves `null` when the
 * provider did not report usage.
 */
export function normalizeTokenUsageFields(
  usage: RawTokenUsageInput | null | undefined,
): NormalizedTokenUsage {
  if (!usage) {
    return { promptTokens: null, completionTokens: null, totalTokens: null };
  }

  const hasPositiveValue =
    (typeof usage.promptTokens === "number" && usage.promptTokens > 0) ||
    (typeof usage.completionTokens === "number" && usage.completionTokens > 0) ||
    (typeof usage.totalTokens === "number" && usage.totalTokens > 0);

  if (usage.reported === false || (usage.reported === undefined && !hasPositiveValue)) {
    return { promptTokens: null, completionTokens: null, totalTokens: null };
  }

  const promptTokens = toNonNegativeInt(usage.promptTokens);
  const completionTokens = toNonNegativeInt(usage.completionTokens);
  let totalTokens = toNonNegativeInt(usage.totalTokens);

  if (totalTokens === null && promptTokens !== null && completionTokens !== null) {
    totalTokens = promptTokens + completionTokens;
  }

  if (promptTokens === null && completionTokens === null && totalTokens === null) {
    return { promptTokens: null, completionTokens: null, totalTokens: null };
  }

  return { promptTokens, completionTokens, totalTokens };
}

/**
 * Format duration in ms for UI display, returning `"Unknown"` when unavailable.
 */
export function formatScanDuration(durationMs: number | null | undefined): string {
  if (typeof durationMs !== "number" || !Number.isFinite(durationMs) || durationMs < 0) {
    return "Unknown";
  }
  if (durationMs < 1000) {
    return `${Math.round(durationMs)}ms`;
  }
  if (durationMs < 60_000) {
    return `${(durationMs / 1000).toFixed(2)}s`;
  }
  return `${(durationMs / 60_000).toFixed(1)}m`;
}

/**
 * Format token count for UI display, returning `"Unknown"` when unavailable.
 */
export function formatTokenCount(tokens: number | null | undefined): string {
  if (typeof tokens !== "number" || !Number.isFinite(tokens) || tokens < 0) {
    return "Unknown";
  }
  return Math.round(tokens).toLocaleString("en-US");
}

/**
 * Aggregate scan durations and token counts across scans without treating missing
 * values as zero. Returns `null` for an aggregate metric when no scan recorded it.
 */
export function aggregateScanTelemetry(
  scans: readonly ScanTelemetryRecord[],
): AggregatedScanTelemetry {
  let scansWithDuration = 0;
  let durationSumMs = 0;
  const durations: number[] = [];

  let scansWithTokenUsage = 0;
  let promptCount = 0;
  let promptSum = 0;
  let completionCount = 0;
  let completionSum = 0;
  let totalCount = 0;
  let totalSum = 0;

  for (const scan of scans) {
    const duration =
      typeof scan.durationMs === "number" &&
      Number.isFinite(scan.durationMs) &&
      scan.durationMs >= 0
        ? scan.durationMs
        : computeScanDurationMs(scan.startedAt, scan.completedAt);

    if (duration !== null) {
      scansWithDuration += 1;
      durationSumMs += duration;
      durations.push(duration);
    }

    const prompt = toNonNegativeInt(scan.promptTokens);
    const completion = toNonNegativeInt(scan.completionTokens);
    let total = toNonNegativeInt(scan.totalTokens);
    if (total === null && prompt !== null && completion !== null) {
      total = prompt + completion;
    }

    if (prompt !== null || completion !== null || total !== null) {
      scansWithTokenUsage += 1;
    }
    if (prompt !== null) {
      promptCount += 1;
      promptSum += prompt;
    }
    if (completion !== null) {
      completionCount += 1;
      completionSum += completion;
    }
    if (total !== null) {
      totalCount += 1;
      totalSum += total;
    }
  }

  const percentiles = computeLatencyPercentiles(durations);

  return {
    totalScans: scans.length,
    scansWithDuration,
    avgDurationMs: scansWithDuration > 0 ? Math.round(durationSumMs / scansWithDuration) : null,
    p95DurationMs: percentiles.p95Ms,
    p99DurationMs: percentiles.p99Ms,
    scansWithTokenUsage,
    totalPromptTokens: promptCount > 0 ? promptSum : null,
    totalCompletionTokens: completionCount > 0 ? completionSum : null,
    totalTokens: totalCount > 0 ? totalSum : null,
  };
}
