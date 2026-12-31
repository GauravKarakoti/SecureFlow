export type RecallSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface RecallFindingSample {
  sampleId: string;
  matchKey: string;
  ruleId: string;
  severity: string;
}

export interface SeverityRecallBreakdown {
  baselineCount: number;
  retainedCount: number;
  droppedCount: number;
  recall: number;
}

export interface RecallRegressionGateResult {
  passed: boolean;
  status: "PASS" | "CRITICAL_RECALL_REGRESSION" | "PINNED_SAMPLE_MISSED" | "HIGH_RECALL_REGRESSION";
  weightedRecallScore: number;
  bySeverity: Record<RecallSeverity, SeverityRecallBreakdown>;
  droppedCriticalMatchKeys: string[];
  droppedPinnedSampleIds: string[];
  reasons: string[];
}

export interface ThroughputSampleInput {
  ruleId: string;
  payloadBytes: number;
  elapsedUs: number;
}

export interface RuleThroughputSummary {
  ruleId: string;
  sampleCount: number;
  p50UsPerKb: number;
  p95UsPerKb: number;
  p99UsPerKb: number;
  maxUsPerKb: number;
}

export interface ThroughputRegressionViolation {
  ruleId: string;
  code: "P95_THROUGHPUT_REGRESSION" | "BACKTRACKING_OUTLIER";
  baselineP95UsPerKb: number;
  candidateP95UsPerKb: number;
  candidateMaxUsPerKb: number;
  ratio: number | null;
  message: string;
}

export interface RuleThroughputRegressionResult {
  passed: boolean;
  minPayloadFloorKb: number;
  maxP95UsPerKbRatio: number;
  maxSingleRunUsPerKb: number;
  baselineSummaries: RuleThroughputSummary[];
  candidateSummaries: RuleThroughputSummary[];
  regressions: ThroughputRegressionViolation[];
}

const SEVERITY_WEIGHTS: Record<RecallSeverity, number> = {
  CRITICAL: 10,
  HIGH: 4,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0.5,
};

function normalizeRecallSeverity(raw: string): RecallSeverity {
  const upper = String(raw ?? "")
    .trim()
    .toUpperCase();
  if (
    upper === "CRITICAL" ||
    upper === "HIGH" ||
    upper === "MEDIUM" ||
    upper === "LOW" ||
    upper === "INFO"
  ) {
    return upper;
  }
  return "MEDIUM";
}

function computePercentile(sorted: readonly number[], pct: number): number {
  if (sorted.length === 0) return 0;
  const rank = Math.ceil((pct / 100) * sorted.length) - 1;
  const idx = Math.max(0, Math.min(sorted.length - 1, rank));
  return Math.round(sorted[idx]! * 100) / 100;
}

/**
 * Evaluates severity-weighted recall between baseline and candidate corpus
 * snapshots so dropping CRITICAL or pinned MUST_DETECT samples fails the gate
 * even when raw removed counts fall under flat numeric thresholds.
 */
export function evaluateSeverityWeightedRecallRegression(input: {
  baselineFindings: readonly RecallFindingSample[];
  candidateFindings: readonly RecallFindingSample[];
  pinnedCriticalSampleIds?: readonly string[];
  minHighRecall?: number;
}): RecallRegressionGateResult {
  const minHighRecall = input.minHighRecall ?? 0.9;
  const candidateByKey = new Map<string, RecallFindingSample>();
  const candidateSampleIds = new Set<string>();
  for (const c of input.candidateFindings) {
    candidateByKey.set(c.matchKey, c);
    candidateSampleIds.add(c.sampleId);
  }

  const counts: Record<RecallSeverity, { baseline: number; retained: number; dropped: number }> = {
    CRITICAL: { baseline: 0, retained: 0, dropped: 0 },
    HIGH: { baseline: 0, retained: 0, dropped: 0 },
    MEDIUM: { baseline: 0, retained: 0, dropped: 0 },
    LOW: { baseline: 0, retained: 0, dropped: 0 },
    INFO: { baseline: 0, retained: 0, dropped: 0 },
  };

  const droppedCriticalMatchKeys: string[] = [];
  let baselineWeight = 0;
  let retainedWeight = 0;

  for (const b of input.baselineFindings) {
    const sev = normalizeRecallSeverity(b.severity);
    const weight = SEVERITY_WEIGHTS[sev];
    counts[sev].baseline += 1;
    baselineWeight += weight;

    const matched = candidateByKey.has(b.matchKey);
    if (matched) {
      // Retaining a match even with a severity upgrade keeps recall intact
      counts[sev].retained += 1;
      retainedWeight += weight;
    } else {
      counts[sev].dropped += 1;
      if (sev === "CRITICAL") {
        droppedCriticalMatchKeys.push(b.matchKey);
      }
    }
  }

  const baselineSampleIds = new Set(input.baselineFindings.map((f) => f.sampleId));
  const droppedPinnedSampleIds: string[] = [];
  for (const pinnedId of input.pinnedCriticalSampleIds ?? []) {
    if (baselineSampleIds.has(pinnedId) && !candidateSampleIds.has(pinnedId)) {
      droppedPinnedSampleIds.push(pinnedId);
    } else if (!baselineSampleIds.has(pinnedId) && !candidateSampleIds.has(pinnedId)) {
      // Pinned fixture missing in candidate also fails protection explicitly
      droppedPinnedSampleIds.push(pinnedId);
    }
  }

  const bySeverity = {
    CRITICAL: {
      baselineCount: counts.CRITICAL.baseline,
      retainedCount: counts.CRITICAL.retained,
      droppedCount: counts.CRITICAL.dropped,
      recall:
        counts.CRITICAL.baseline === 0
          ? 1
          : Math.round((counts.CRITICAL.retained / counts.CRITICAL.baseline) * 10000) / 10000,
    },
    HIGH: {
      baselineCount: counts.HIGH.baseline,
      retainedCount: counts.HIGH.retained,
      droppedCount: counts.HIGH.dropped,
      recall:
        counts.HIGH.baseline === 0
          ? 1
          : Math.round((counts.HIGH.retained / counts.HIGH.baseline) * 10000) / 10000,
    },
    MEDIUM: {
      baselineCount: counts.MEDIUM.baseline,
      retainedCount: counts.MEDIUM.retained,
      droppedCount: counts.MEDIUM.dropped,
      recall:
        counts.MEDIUM.baseline === 0
          ? 1
          : Math.round((counts.MEDIUM.retained / counts.MEDIUM.baseline) * 10000) / 10000,
    },
    LOW: {
      baselineCount: counts.LOW.baseline,
      retainedCount: counts.LOW.retained,
      droppedCount: counts.LOW.dropped,
      recall:
        counts.LOW.baseline === 0
          ? 1
          : Math.round((counts.LOW.retained / counts.LOW.baseline) * 10000) / 10000,
    },
    INFO: {
      baselineCount: counts.INFO.baseline,
      retainedCount: counts.INFO.retained,
      droppedCount: counts.INFO.dropped,
      recall:
        counts.INFO.baseline === 0
          ? 1
          : Math.round((counts.INFO.retained / counts.INFO.baseline) * 10000) / 10000,
    },
  };

  const weightedRecallScore =
    baselineWeight === 0 ? 1 : Math.round((retainedWeight / baselineWeight) * 10000) / 10000;

  const reasons: string[] = [];
  let status: RecallRegressionGateResult["status"] = "PASS";

  if (droppedPinnedSampleIds.length > 0) {
    status = "PINNED_SAMPLE_MISSED";
    reasons.push(
      `Missed ${droppedPinnedSampleIds.length} pinned MUST_DETECT corpus sample(s): ${droppedPinnedSampleIds.join(", ")}`,
    );
  }
  if (droppedCriticalMatchKeys.length > 0) {
    status = "CRITICAL_RECALL_REGRESSION";
    reasons.push(
      `CRITICAL recall dropped to ${(bySeverity.CRITICAL.recall * 100).toFixed(1)}% (${droppedCriticalMatchKeys.length} finding(s) lost).`,
    );
  }
  if (bySeverity.HIGH.baselineCount > 0 && bySeverity.HIGH.recall < minHighRecall) {
    if (status === "PASS") {
      status = "HIGH_RECALL_REGRESSION";
    }
    reasons.push(
      `HIGH severity recall (${(bySeverity.HIGH.recall * 100).toFixed(1)}%) dropped below ${(minHighRecall * 100).toFixed(1)}%.`,
    );
  }

  return {
    passed: reasons.length === 0,
    status,
    weightedRecallScore,
    bySeverity,
    droppedCriticalMatchKeys,
    droppedPinnedSampleIds,
    reasons,
  };
}

function summarizeRuleSamples(
  samples: readonly ThroughputSampleInput[],
  minPayloadFloorKb: number,
): Map<string, RuleThroughputSummary> {
  const grouped = new Map<string, number[]>();
  for (const s of samples) {
    const ruleId = s.ruleId.trim();
    if (!ruleId || !Number.isFinite(s.elapsedUs) || s.elapsedUs < 0) continue;
    const payloadKb = Math.max(minPayloadFloorKb, Math.max(0, s.payloadBytes) / 1024);
    const usPerKb = s.elapsedUs / payloadKb;
    const list = grouped.get(ruleId) ?? [];
    list.push(usPerKb);
    grouped.set(ruleId, list);
  }

  const summaries = new Map<string, RuleThroughputSummary>();
  for (const [ruleId, vals] of grouped.entries()) {
    const sorted = [...vals].sort((a, b) => a - b);
    summaries.set(ruleId, {
      ruleId,
      sampleCount: sorted.length,
      p50UsPerKb: computePercentile(sorted, 50),
      p95UsPerKb: computePercentile(sorted, 95),
      p99UsPerKb: computePercentile(sorted, 99),
      maxUsPerKb: computePercentile(sorted, 100),
    });
  }
  return summaries;
}

/**
 * Evaluates normalized microsecond-per-KB throughput across baseline vs candidate
 * rule runs using floor smoothing so small inputs do not distort p95/p99 checks
 * while exponential/polynomial regex backtracking outliers fail fast.
 */
export function evaluateRuleThroughputRegression(input: {
  baselineSamples: readonly ThroughputSampleInput[];
  candidateSamples: readonly ThroughputSampleInput[];
  maxP95UsPerKbRatio?: number;
  maxSingleRunUsPerKb?: number;
  minPayloadFloorKb?: number;
}): RuleThroughputRegressionResult {
  const maxP95UsPerKbRatio = Math.max(1, input.maxP95UsPerKbRatio ?? 1.35);
  const maxSingleRunUsPerKb = Math.max(1, input.maxSingleRunUsPerKb ?? 5_000);
  const minPayloadFloorKb = Math.max(0.05, input.minPayloadFloorKb ?? 0.25);

  const baselineMap = summarizeRuleSamples(input.baselineSamples, minPayloadFloorKb);
  const candidateMap = summarizeRuleSamples(input.candidateSamples, minPayloadFloorKb);
  const regressions: ThroughputRegressionViolation[] = [];

  for (const cand of candidateMap.values()) {
    const base = baselineMap.get(cand.ruleId);
    const baselineP95 = base?.p95UsPerKb ?? 0;

    if (cand.maxUsPerKb > maxSingleRunUsPerKb) {
      regressions.push({
        ruleId: cand.ruleId,
        code: "BACKTRACKING_OUTLIER",
        baselineP95UsPerKb: baselineP95,
        candidateP95UsPerKb: cand.p95UsPerKb,
        candidateMaxUsPerKb: cand.maxUsPerKb,
        ratio: baselineP95 > 0 ? Math.round((cand.p95UsPerKb / baselineP95) * 100) / 100 : null,
        message: `Rule '${cand.ruleId}' hit peak ${cand.maxUsPerKb} us/KB (exceeds single-run cap ${maxSingleRunUsPerKb} us/KB).`,
      });
      continue;
    }

    if (baselineP95 > 0) {
      const ratio = cand.p95UsPerKb / baselineP95;
      if (ratio > maxP95UsPerKbRatio) {
        regressions.push({
          ruleId: cand.ruleId,
          code: "P95_THROUGHPUT_REGRESSION",
          baselineP95UsPerKb: baselineP95,
          candidateP95UsPerKb: cand.p95UsPerKb,
          candidateMaxUsPerKb: cand.maxUsPerKb,
          ratio: Math.round(ratio * 100) / 100,
          message: `Rule '${cand.ruleId}' p95 latency regressed ${ratio.toFixed(2)}x (${baselineP95} -> ${cand.p95UsPerKb} us/KB; max ${maxP95UsPerKbRatio}x).`,
        });
      }
    }
  }

  return {
    passed: regressions.length === 0,
    minPayloadFloorKb,
    maxP95UsPerKbRatio,
    maxSingleRunUsPerKb,
    baselineSummaries: Array.from(baselineMap.values()).sort((a, b) =>
      a.ruleId.localeCompare(b.ruleId),
    ),
    candidateSummaries: Array.from(candidateMap.values()).sort((a, b) =>
      a.ruleId.localeCompare(b.ruleId),
    ),
    regressions,
  };
}
