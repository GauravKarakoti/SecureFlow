export interface PrometheusHistogramInput {
  metricName: string;
  help: string;
  bucketsSec: readonly number[];
  observationsSec: readonly number[];
  labels?: Record<string, string>;
  strictBuckets?: boolean;
}

export interface HistogramBucketCount {
  le: string;
  upperBound: number | null;
  cumulativeCount: number;
}

export interface PrometheusHistogramSeries {
  metricName: string;
  buckets: HistogramBucketCount[];
  sum: number;
  count: number;
  ignoredObservations: number;
  sanitizedLabels: Record<string, string>;
  lines: string[];
  expositionText: string;
}

export interface InstallationQueueGaugeSample {
  installationId: string;
  depth: number;
  updatedAtMs: number;
}

export interface PruneInstallationGaugesOptions {
  nowMs?: number;
  staleTtlMs: number;
  maxSeries: number;
  overflowLabel?: string;
}

export interface PruneInstallationGaugesResult {
  active: InstallationQueueGaugeSample[];
  queueDepthPerInstallation: Record<string, number>;
  droppedStaleCount: number;
  overflowedSeriesCount: number;
  overflowDepthTotal: number;
}

const VALID_METRIC_NAME_RE = /^[a-zA-Z_:][a-zA-Z0-9_:]*$/;
const VALID_LABEL_NAME_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
const DEFAULT_LATENCY_BUCKETS_SEC = [0.1, 0.25, 0.5, 1, 2.5, 5, 10] as const;

/**
 * Escapes Prometheus 0.0.4 / OpenMetrics label values deterministically to
 * neutralize backslash, newline metric-injection, and quote breakouts.
 */
export function escapePrometheusLabelValue(value: unknown): string {
  return String(value ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/\n/g, "\\n")
    .replace(/\r/g, "\\r")
    .replace(/"/g, '\\"');
}

function formatEscapedLabelBlock(
  labels: Record<string, string>,
  extraPairs: Array<[string, string]> = [],
): string {
  const entries = Object.entries(labels)
    .filter(([k]) => VALID_LABEL_NAME_RE.test(k) && k !== "le")
    .sort(([a], [b]) => a.localeCompare(b));
  const combined: Array<[string, string]> = [...entries, ...extraPairs];
  if (combined.length === 0) {
    return "";
  }
  const rendered = combined.map(([key, val]) => `${key}="${escapePrometheusLabelValue(val)}"`);
  return `{${rendered.join(",")}}`;
}

function normalizeBuckets(bucketsSec: readonly number[], strictBuckets: boolean): number[] {
  if (strictBuckets) {
    if (bucketsSec.length === 0) {
      throw new Error("Histogram buckets array must not be empty");
    }
    let prev = 0;
    for (const bound of bucketsSec) {
      if (typeof bound !== "number" || !Number.isFinite(bound) || bound <= 0) {
        throw new Error(`Invalid non-positive or non-finite bucket boundary: ${bound}`);
      }
      if (bound <= prev) {
        throw new Error(
          `Histogram buckets must be strictly ascending (${prev} followed by ${bound})`,
        );
      }
      prev = bound;
    }
    return [...bucketsSec];
  }

  const deduped = new Set<number>();
  for (const bound of bucketsSec) {
    if (typeof bound === "number" && Number.isFinite(bound) && bound > 0) {
      deduped.add(bound);
    }
  }
  const sorted = Array.from(deduped).sort((a, b) => a - b);
  return sorted.length > 0 ? sorted : [...DEFAULT_LATENCY_BUCKETS_SEC];
}

/**
 * Builds a cumulative Prometheus 0.0.4 histogram (`_bucket`, `+Inf`, `_sum`, `_count`)
 * enforcing strictly monotonic bucket invariants and safe label value escaping.
 */
export function buildPrometheusHistogramSeries(
  input: PrometheusHistogramInput,
): PrometheusHistogramSeries {
  if (!VALID_METRIC_NAME_RE.test(input.metricName)) {
    throw new Error(`Invalid Prometheus histogram metric name: "${input.metricName}"`);
  }

  const bounds = normalizeBuckets(input.bucketsSec, Boolean(input.strictBuckets));
  const sanitizedLabels: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.labels ?? {})) {
    if (VALID_LABEL_NAME_RE.test(k) && k !== "le") {
      sanitizedLabels[k] = String(v);
    }
  }

  const bucketCounts = new Array<number>(bounds.length).fill(0);
  let validCount = 0;
  let ignoredObservations = 0;
  let sum = 0;

  for (const sample of input.observationsSec) {
    if (typeof sample !== "number" || !Number.isFinite(sample) || sample <= 0) {
      ignoredObservations += 1;
      continue;
    }
    validCount += 1;
    sum += sample;
    for (let i = 0; i < bounds.length; i += 1) {
      if (sample <= bounds[i]!) {
        bucketCounts[i] += 1;
      }
    }
  }

  const buckets: HistogramBucketCount[] = bounds.map((bound, idx) => ({
    le: String(bound),
    upperBound: bound,
    cumulativeCount: bucketCounts[idx]!,
  }));
  buckets.push({
    le: "+Inf",
    upperBound: null,
    cumulativeCount: validCount,
  });

  // Assert cumulative monotonicity invariant before serialization
  for (let i = 1; i < buckets.length; i += 1) {
    if (buckets[i]!.cumulativeCount < buckets[i - 1]!.cumulativeCount) {
      throw new Error("Cumulative histogram monotonicity invariant violated");
    }
  }

  const safeHelp = String(input.help).replace(/\\/g, "\\\\").replace(/\n/g, " ");
  const lines: string[] = [
    `# HELP ${input.metricName} ${safeHelp}`,
    `# TYPE ${input.metricName} histogram`,
  ];

  for (const bucket of buckets) {
    const labelBlock = formatEscapedLabelBlock(sanitizedLabels, [["le", bucket.le]]);
    lines.push(`${input.metricName}_bucket${labelBlock} ${bucket.cumulativeCount}`);
  }

  const baseLabels = formatEscapedLabelBlock(sanitizedLabels);
  lines.push(`${input.metricName}_sum${baseLabels} ${sum}`);
  lines.push(`${input.metricName}_count${baseLabels} ${validCount}`);
  lines.push("");

  return {
    metricName: input.metricName,
    buckets,
    sum,
    count: validCount,
    ignoredObservations,
    sanitizedLabels,
    lines,
    expositionText: lines.join("\n"),
  };
}

/**
 * Reaps stale installation queue gauges older than `staleTtlMs`, sorts active
 * gauges by `(depth desc, updatedAtMs desc)`, caps at `maxSeries`, and folds any
 * overflow tail into an `__overflow__` aggregate gauge to bound cardinality.
 */
export function pruneStaleInstallationGauges(
  gauges: ReadonlyArray<InstallationQueueGaugeSample>,
  options: PruneInstallationGaugesOptions,
): PruneInstallationGaugesResult {
  const nowMs =
    typeof options.nowMs === "number" && Number.isFinite(options.nowMs)
      ? options.nowMs
      : Date.now();
  const staleTtlMs = Math.max(0, options.staleTtlMs);
  const maxSeries = Math.max(1, Math.floor(options.maxSeries));
  const overflowLabel = options.overflowLabel ?? "__overflow__";

  const latestByInstallation = new Map<string, InstallationQueueGaugeSample>();
  let droppedStaleCount = 0;

  for (const sample of gauges) {
    const id = sample.installationId?.trim();
    if (!id) continue;
    const depth =
      typeof sample.depth === "number" && Number.isFinite(sample.depth)
        ? Math.max(0, Math.floor(sample.depth))
        : 0;
    const updatedAtMs =
      typeof sample.updatedAtMs === "number" && Number.isFinite(sample.updatedAtMs)
        ? sample.updatedAtMs
        : nowMs;

    if (nowMs - updatedAtMs > staleTtlMs) {
      droppedStaleCount += 1;
      continue;
    }

    const existing = latestByInstallation.get(id);
    if (!existing || updatedAtMs >= existing.updatedAtMs) {
      latestByInstallation.set(id, {
        installationId: id,
        depth,
        updatedAtMs,
      });
    }
  }

  const sortedActive = Array.from(latestByInstallation.values()).sort(
    (a, b) =>
      b.depth - a.depth ||
      b.updatedAtMs - a.updatedAtMs ||
      a.installationId.localeCompare(b.installationId),
  );

  const retained = sortedActive.slice(0, maxSeries);
  const overflowed = sortedActive.slice(maxSeries);

  const queueDepthPerInstallation: Record<string, number> = {};
  for (const entry of retained) {
    queueDepthPerInstallation[entry.installationId] = entry.depth;
  }

  let overflowDepthTotal = 0;
  if (overflowed.length > 0) {
    for (const entry of overflowed) {
      overflowDepthTotal += entry.depth;
    }
    queueDepthPerInstallation[overflowLabel] = overflowDepthTotal;
  }

  return {
    active: retained,
    queueDepthPerInstallation,
    droppedStaleCount,
    overflowedSeriesCount: overflowed.length,
    overflowDepthTotal,
  };
}
