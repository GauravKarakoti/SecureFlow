export const OVERFLOW_LABEL_VALUE = "__overflow__";

export interface DrainReadinessStatus {
  status: "READY" | "DRAINING";
  httpStatus: 200 | 503;
  remainingGraceSeconds: number;
}

export interface BoundedLabelResolution {
  labels: Record<string, string>;
  overflowed: boolean;
  cardinality: number;
}

/**
 * Sanitizes a Prometheus label value by stripping control characters/newlines,
 * escaping backslashes/quotes, and clamping length to prevent metric corruption.
 */
export function sanitizePrometheusLabelValue(raw: string, maxLen = 128): string {
  const cleaned = String(raw ?? "")
    .replace(/[\r\n\t\x00-\x1f]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .trim();
  if (!cleaned) return "unknown";
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

/**
 * Caps distinct label combinations per Prometheus metric family, routing excess
 * series into a bounded `__overflow__` bucket to prevent cardinality explosions.
 */
export class MetricCardinalityLimiter {
  private readonly seenByFamily = new Map<string, Set<string>>();
  private readonly maxCardinality: number;

  constructor(maxCardinality = 100) {
    this.maxCardinality = Math.max(1, Math.floor(maxCardinality));
  }

  resolveLabels(
    metricFamily: string,
    rawLabels: Record<string, string>,
  ): BoundedLabelResolution {
    let seen = this.seenByFamily.get(metricFamily);
    if (!seen) {
      seen = new Set<string>();
      this.seenByFamily.set(metricFamily, seen);
    }

    const sanitized: Record<string, string> = {};
    const keys = Object.keys(rawLabels).sort();
    for (const k of keys) {
      sanitized[k] = sanitizePrometheusLabelValue(rawLabels[k] ?? "");
    }

    const signature = keys.map((k) => `${k}=${sanitized[k]}`).join("|");
    if (seen.has(signature)) {
      return { labels: sanitized, overflowed: false, cardinality: seen.size };
    }

    if (seen.size < this.maxCardinality) {
      seen.add(signature);
      return { labels: sanitized, overflowed: false, cardinality: seen.size };
    }

    const overflowLabels: Record<string, string> = {};
    for (const k of keys) {
      overflowLabels[k] = OVERFLOW_LABEL_VALUE;
    }
    return {
      labels: overflowLabels,
      overflowed: true,
      cardinality: seen.size,
    };
  }

  formatLabelSet(labels: Record<string, string>): string {
    const entries = Object.keys(labels)
      .sort()
      .map((k) => `${k}="${labels[k]}"`);
    return entries.length > 0 ? `{${entries.join(",")}}` : "";
  }

  reset(metricFamily?: string): void {
    if (metricFamily) {
      this.seenByFamily.delete(metricFamily);
    } else {
      this.seenByFamily.clear();
    }
  }
}

export const defaultMetricCardinalityLimiter = new MetricCardinalityLimiter(200);

/**
 * Evaluates Kubernetes/load-balancer readiness status during server shutdown,
 * reporting 503 DRAINING with remaining grace seconds once shutdown starts.
 */
export function evaluateDrainReadiness(input: {
  shuttingDown: boolean;
  startedAtMs?: number | null;
  timeoutMs?: number;
  nowMs?: number;
}): DrainReadinessStatus {
  if (!input.shuttingDown) {
    return { status: "READY", httpStatus: 200, remainingGraceSeconds: 0 };
  }

  const timeoutMs = Math.max(0, input.timeoutMs ?? 25_000);
  const nowMs = input.nowMs ?? Date.now();
  const startedAtMs = input.startedAtMs ?? nowMs;
  const elapsedMs = Math.max(0, nowMs - startedAtMs);
  const remainingGraceSeconds = Math.max(0, Math.ceil((timeoutMs - elapsedMs) / 1000));

  return {
    status: "DRAINING",
    httpStatus: 503,
    remainingGraceSeconds,
  };
}

export class BoundedLabelRegistry {
  private readonly maxPerLabel: number;
  private readonly seen = new Map<string, Set<string>>();
  private readonly overflowCounts = new Map<string, number>();

  constructor(maxPerLabel = 100) {
    this.maxPerLabel = Math.max(1, Math.floor(maxPerLabel));
  }

  normalizeValue(labelName: string, rawValue: string): string {
    const clean = sanitizePrometheusLabelValue(rawValue);
    let set = this.seen.get(labelName);
    if (!set) {
      set = new Set<string>();
      this.seen.set(labelName, set);
    }
    if (set.has(clean)) return clean;
    if (set.size < this.maxPerLabel) {
      set.add(clean);
      return clean;
    }
    this.overflowCounts.set(labelName, (this.overflowCounts.get(labelName) ?? 0) + 1);
    return "__other__";
  }

  getOverflowCount(labelName: string): number {
    return this.overflowCounts.get(labelName) ?? 0;
  }
}
