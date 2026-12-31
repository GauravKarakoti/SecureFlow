import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { parseUnifiedPatch, renderNumberedLines } from "@/lib/armor/diff";
import type { FileChange } from "@/lib/armor/scanner";
import { REGISTERED_RULE_RUNNERS, type RegisteredRuleRunner } from "./registry";
import {
  getScanBenchmarkCorpus,
  type BenchmarkCorpusEntry,
  type ScanBenchmarkCorpus,
} from "./benchmark-corpus";
import {
  evaluateRuleThroughputRegression,
  type RuleThroughputRegressionResult,
  type ThroughputSampleInput,
} from "./recall-latency-gate";

export const SCAN_BENCHMARK_SCHEMA_VERSION = "1.0.0";
export const PARSER_BENCHMARK_RULE_ID = "unified-diff-parser";
export const MIN_BASELINE_UPDATE_REASON_LENGTH = 15;

export interface BenchmarkTolerances {
  /** Allowed percentage increase in median overall duration before failing CI. */
  totalDurationRegressionPercent: number;
  /** Minimum absolute increase (ms) required before total duration failure triggers (absorbs tiny jitter). */
  minTotalAbsoluteDeltaMs: number;
  /** Allowed percentage increase in per-rule median duration before failing CI. */
  ruleDurationRegressionPercent: number;
  /** Minimum absolute increase (ms) required before a per-rule regression fails CI. */
  minRuleAbsoluteDeltaMs: number;
  /** Allowed percentage increase in peak heap usage before failing CI. */
  peakHeapRegressionPercent: number;
  /** Minimum absolute heap growth (MB) before a memory regression fails CI. */
  minHeapAbsoluteDeltaMb: number;
}

export const DEFAULT_BENCHMARK_TOLERANCES: BenchmarkTolerances = {
  totalDurationRegressionPercent: 100,
  minTotalAbsoluteDeltaMs: 250,
  ruleDurationRegressionPercent: 150,
  minRuleAbsoluteDeltaMs: 60,
  peakHeapRegressionPercent: 60,
  minHeapAbsoluteDeltaMb: 32,
};

export interface RuleBenchmarkMetric {
  id: string;
  name: string;
  moduleFile: string;
  medianMs: number;
  p95Ms: number;
  maxMs: number;
  heapDeltaKb: number;
  findingsCount: number;
}

export interface FileBenchmarkMetric {
  id: string;
  filename: string;
  source: BenchmarkCorpusEntry["source"];
  lineCount: number;
  byteSize: number;
  medianMs: number;
  maxMs: number;
  findingsCount: number;
}

export interface ScanBenchmarkReport {
  schemaVersion: string;
  generatedAt: string;
  nodeVersion: string;
  platform: string;
  corpusDigest: string;
  totalFiles: number;
  totalLines: number;
  totalBytes: number;
  warmupIterations: number;
  measuredIterations: number;
  overall: {
    medianTotalMs: number;
    p95TotalMs: number;
    maxTotalMs: number;
    scanHeapDeltaMb: number;
    peakHeapUsedMb: number;
    maxRssMb: number;
    totalFindings: number;
  };
  rules: RuleBenchmarkMetric[];
  files: FileBenchmarkMetric[];
  slowestRules: RuleBenchmarkMetric[];
  slowestFiles: FileBenchmarkMetric[];
}

export interface BenchmarkBaselineFile {
  schemaVersion: string;
  updatedAt: string;
  updateReason: string;
  updatedFromCommit: string;
  corpusDigest: string;
  tolerances: BenchmarkTolerances;
  overall: {
    medianTotalMs: number;
    scanHeapDeltaMb: number;
    peakHeapUsedMb: number;
  };
  rules: Record<
    string,
    {
      medianMs: number;
      heapDeltaKb: number;
    }
  >;
  files: Record<
    string,
    {
      medianMs: number;
      lineCount: number;
      byteSize: number;
    }
  >;
}

export interface RegressionFinding {
  scope: "overall" | "rule" | "memory" | "corpus";
  targetId: string;
  baselineValue: number;
  currentValue: number;
  unit: "ms" | "MB" | "digest";
  deltaPercent: number;
  allowedLimit: number;
  message: string;
}

export interface BenchmarkComparisonResult {
  passed: boolean;
  regressions: RegressionFinding[];
  newRules: string[];
  slowestRules: RuleBenchmarkMetric[];
  slowestFiles: FileBenchmarkMetric[];
  tolerances: BenchmarkTolerances;
}

export interface RunScanBenchmarkOptions {
  corpus?: ScanBenchmarkCorpus;
  runners?: readonly RegisteredRuleRunner[];
  warmupIterations?: number;
  iterations?: number;
  topSlowCount?: number;
  includePerFile?: boolean;
  forceGcBetweenIterations?: boolean;
  now?: () => Date;
}

function roundMetric(value: number, decimals = 3): number {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

function computePercentile(sortedAsc: readonly number[], percentile: number): number {
  if (sortedAsc.length === 0) return 0;
  if (sortedAsc.length === 1) return sortedAsc[0];
  const index = Math.min(
    sortedAsc.length - 1,
    Math.max(0, Math.ceil((percentile / 100) * sortedAsc.length) - 1),
  );
  return sortedAsc[index];
}

function median(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

function maybeRunGc(enabled: boolean): void {
  if (!enabled) return;
  const gc = (globalThis as { gc?: () => void }).gc;
  if (typeof gc === "function") {
    gc();
  }
}

function runParserStep(files: readonly FileChange[]): number {
  let parsedLineTotal = 0;
  for (const file of files) {
    const parsed = parseUnifiedPatch(file.patch ?? "");
    const rendered = renderNumberedLines(parsed);
    parsedLineTotal += rendered.length;
  }
  return parsedLineTotal;
}

/**
 * Executes deterministic warmup + measured iterations across the diff parser and
 * every registered deterministic rule runner, recording per-rule, per-file, and
 * overall timing and heap memory statistics.
 */
export function runScanBenchmark(options: RunScanBenchmarkOptions = {}): ScanBenchmarkReport {
  const corpus = options.corpus ?? getScanBenchmarkCorpus();
  const runners = options.runners ?? REGISTERED_RULE_RUNNERS;
  const warmupIterations = Math.max(0, options.warmupIterations ?? 2);
  const measuredIterations = Math.max(1, options.iterations ?? 5);
  const topSlowCount = Math.max(1, options.topSlowCount ?? 10);
  const includePerFile = options.includePerFile ?? true;
  const useGc = options.forceGcBetweenIterations ?? true;
  const now = options.now ?? (() => new Date());

  const files = corpus.entries.map((e) => e.file);

  const perRuleDurations = new Map<string, number[]>();
  const perRuleHeapDeltasKb = new Map<string, number[]>();
  const perRuleFindings = new Map<string, number>();

  const ruleOrder: Array<{ id: string; name: string; moduleFile: string }> = [
    {
      id: PARSER_BENCHMARK_RULE_ID,
      name: "Unified Diff Parser & Line Renderer",
      moduleFile: "@/lib/armor/diff.ts",
    },
    ...runners.map((r) => ({ id: r.id, name: r.name, moduleFile: r.moduleFile })),
  ];

  for (const meta of ruleOrder) {
    perRuleDurations.set(meta.id, []);
    perRuleHeapDeltasKb.set(meta.id, []);
    perRuleFindings.set(meta.id, 0);
  }

  const totalRunDurations: number[] = [];
  const totalRunHeapDeltasBytes: number[] = [];
  let peakHeapBytes = process.memoryUsage().heapUsed;
  let maxRssBytes = process.memoryUsage().rss;
  let lastTotalFindings = 0;

  const totalRuns = warmupIterations + measuredIterations;
  for (let iter = 0; iter < totalRuns; iter += 1) {
    const isMeasured = iter >= warmupIterations;
    maybeRunGc(useGc);

    const iterStartHeap = process.memoryUsage().heapUsed;
    let iterPeakHeap = iterStartHeap;
    const runStart = performance.now();
    let iterFindingsCount = 0;

    // 1. Parser benchmark
    const parserHeapBefore = process.memoryUsage().heapUsed;
    const parserStart = performance.now();
    runParserStep(files);
    const parserElapsed = performance.now() - parserStart;
    const parserMemAfter = process.memoryUsage();
    iterPeakHeap = Math.max(iterPeakHeap, parserMemAfter.heapUsed);
    peakHeapBytes = Math.max(peakHeapBytes, parserMemAfter.heapUsed);
    maxRssBytes = Math.max(maxRssBytes, parserMemAfter.rss);

    if (isMeasured) {
      perRuleDurations.get(PARSER_BENCHMARK_RULE_ID)!.push(parserElapsed);
      perRuleHeapDeltasKb
        .get(PARSER_BENCHMARK_RULE_ID)!
        .push((parserMemAfter.heapUsed - parserHeapBefore) / 1024);
    }

    // 2. Deterministic rule runners
    for (const runner of runners) {
      const heapBefore = process.memoryUsage().heapUsed;
      const start = performance.now();
      const findings = runner.run(files, { repositoryId: "benchmark-corpus" });
      const elapsed = performance.now() - start;
      const memAfter = process.memoryUsage();

      iterPeakHeap = Math.max(iterPeakHeap, memAfter.heapUsed);
      peakHeapBytes = Math.max(peakHeapBytes, memAfter.heapUsed);
      maxRssBytes = Math.max(maxRssBytes, memAfter.rss);
      iterFindingsCount += findings.length;

      if (isMeasured) {
        perRuleDurations.get(runner.id)!.push(elapsed);
        perRuleHeapDeltasKb.get(runner.id)!.push((memAfter.heapUsed - heapBefore) / 1024);
        perRuleFindings.set(runner.id, findings.length);
      }
    }

    const totalElapsed = performance.now() - runStart;
    if (isMeasured) {
      totalRunDurations.push(totalElapsed);
      totalRunHeapDeltasBytes.push(Math.max(0, iterPeakHeap - iterStartHeap));
      lastTotalFindings = iterFindingsCount;
    }
  }

  // 3. Per-file timings (evaluating parser + all rules on each corpus entry)
  const fileMetrics: FileBenchmarkMetric[] = [];
  if (includePerFile) {
    for (const entry of corpus.entries) {
      const singleFileList = [entry.file];
      const fileDurations: number[] = [];
      let entryFindings = 0;

      for (let w = 0; w < Math.min(1, warmupIterations); w += 1) {
        runParserStep(singleFileList);
        for (const runner of runners) {
          runner.run(singleFileList, { repositoryId: "benchmark-corpus" });
        }
      }

      for (let m = 0; m < measuredIterations; m += 1) {
        const start = performance.now();
        runParserStep(singleFileList);
        let findingsForFile = 0;
        for (const runner of runners) {
          findingsForFile += runner.run(singleFileList, {
            repositoryId: "benchmark-corpus",
          }).length;
        }
        fileDurations.push(performance.now() - start);
        entryFindings = findingsForFile;
        peakHeapBytes = Math.max(peakHeapBytes, process.memoryUsage().heapUsed);
      }

      fileMetrics.push({
        id: entry.id,
        filename: entry.file.filename,
        source: entry.source,
        lineCount: entry.lineCount,
        byteSize: entry.byteSize,
        medianMs: roundMetric(median(fileDurations)),
        maxMs: roundMetric(Math.max(...fileDurations)),
        findingsCount: entryFindings,
      });
    }
  }

  const ruleMetrics: RuleBenchmarkMetric[] = ruleOrder.map((meta) => {
    const durations = perRuleDurations.get(meta.id) ?? [0];
    const sorted = [...durations].sort((a, b) => a - b);
    const heapDeltas = perRuleHeapDeltasKb.get(meta.id) ?? [0];
    return {
      id: meta.id,
      name: meta.name,
      moduleFile: meta.moduleFile,
      medianMs: roundMetric(median(durations)),
      p95Ms: roundMetric(computePercentile(sorted, 95)),
      maxMs: roundMetric(Math.max(...durations)),
      heapDeltaKb: roundMetric(median(heapDeltas), 1),
      findingsCount: perRuleFindings.get(meta.id) ?? 0,
    };
  });

  const sortedTotalDurations = [...totalRunDurations].sort((a, b) => a - b);
  const slowestRules = [...ruleMetrics]
    .sort((a, b) => b.medianMs - a.medianMs)
    .slice(0, topSlowCount);
  const slowestFiles = [...fileMetrics]
    .sort((a, b) => b.medianMs - a.medianMs)
    .slice(0, topSlowCount);

  return {
    schemaVersion: SCAN_BENCHMARK_SCHEMA_VERSION,
    generatedAt: now().toISOString(),
    nodeVersion: process.version,
    platform: `${process.platform}-${process.arch}`,
    corpusDigest: corpus.corpusDigest,
    totalFiles: corpus.totalFiles,
    totalLines: corpus.totalLines,
    totalBytes: corpus.totalBytes,
    warmupIterations,
    measuredIterations,
    overall: {
      medianTotalMs: roundMetric(median(totalRunDurations)),
      p95TotalMs: roundMetric(computePercentile(sortedTotalDurations, 95)),
      maxTotalMs: roundMetric(Math.max(...totalRunDurations)),
      scanHeapDeltaMb: roundMetric(median(totalRunHeapDeltasBytes) / (1024 * 1024), 2),
      peakHeapUsedMb: roundMetric(peakHeapBytes / (1024 * 1024), 2),
      maxRssMb: roundMetric(maxRssBytes / (1024 * 1024), 2),
      totalFindings: lastTotalFindings,
    },
    rules: ruleMetrics,
    files: fileMetrics,
    slowestRules,
    slowestFiles,
  };
}

/**
 * Evaluates a benchmark run against the stored baseline with documented tolerances
 * and minimum absolute jitter floors.
 */
export function evaluateBenchmarkAgainstBaseline(
  report: ScanBenchmarkReport,
  baseline: BenchmarkBaselineFile,
  toleranceOverrides: Partial<BenchmarkTolerances> = {},
): BenchmarkComparisonResult {
  const tolerances: BenchmarkTolerances = {
    ...DEFAULT_BENCHMARK_TOLERANCES,
    ...baseline.tolerances,
    ...toleranceOverrides,
  };

  const regressions: RegressionFinding[] = [];
  const newRules: string[] = [];

  if (baseline.corpusDigest && report.corpusDigest !== baseline.corpusDigest) {
    regressions.push({
      scope: "corpus",
      targetId: "corpusDigest",
      baselineValue: 0,
      currentValue: 1,
      unit: "digest",
      deltaPercent: 0,
      allowedLimit: 0,
      message: `Benchmark corpus digest changed (${baseline.corpusDigest.slice(0, 12)} -> ${report.corpusDigest.slice(0, 12)}). Update baseline with an explicit commit & explanation when intentionally changing the corpus.`,
    });
  }

  // Overall total duration regression
  const baseTotal = baseline.overall.medianTotalMs;
  const currTotal = report.overall.medianTotalMs;
  const allowedTotal = Math.max(
    baseTotal * (1 + tolerances.totalDurationRegressionPercent / 100),
    baseTotal + tolerances.minTotalAbsoluteDeltaMs,
  );
  if (currTotal > allowedTotal) {
    const pct = baseTotal > 0 ? roundMetric(((currTotal - baseTotal) / baseTotal) * 100, 1) : 100;
    regressions.push({
      scope: "overall",
      targetId: "totalDuration",
      baselineValue: baseTotal,
      currentValue: currTotal,
      unit: "ms",
      deltaPercent: pct,
      allowedLimit: roundMetric(allowedTotal),
      message: `Total scan median duration regressed from ${baseTotal}ms to ${currTotal}ms (+${pct}%, limit ${roundMetric(allowedTotal)}ms).`,
    });
  }

  // Scan heap allocation growth regression
  const baseHeap = baseline.overall.scanHeapDeltaMb;
  const currHeap = report.overall.scanHeapDeltaMb;
  const allowedHeap = Math.max(
    baseHeap * (1 + tolerances.peakHeapRegressionPercent / 100),
    baseHeap + tolerances.minHeapAbsoluteDeltaMb,
  );
  if (currHeap > allowedHeap) {
    const pct = baseHeap > 0 ? roundMetric(((currHeap - baseHeap) / baseHeap) * 100, 1) : 100;
    regressions.push({
      scope: "memory",
      targetId: "scanHeapDeltaMb",
      baselineValue: baseHeap,
      currentValue: currHeap,
      unit: "MB",
      deltaPercent: pct,
      allowedLimit: roundMetric(allowedHeap, 2),
      message: `Scan heap allocation delta regressed from ${baseHeap}MB to ${currHeap}MB (+${pct}%, limit ${roundMetric(allowedHeap, 2)}MB).`,
    });
  }

  // Per-rule duration regressions
  for (const rule of report.rules) {
    const baseRule = baseline.rules[rule.id];
    if (!baseRule) {
      newRules.push(rule.id);
      continue;
    }
    const allowedRuleMs = Math.max(
      baseRule.medianMs * (1 + tolerances.ruleDurationRegressionPercent / 100),
      baseRule.medianMs + tolerances.minRuleAbsoluteDeltaMs,
    );
    if (rule.medianMs > allowedRuleMs) {
      const pct =
        baseRule.medianMs > 0
          ? roundMetric(((rule.medianMs - baseRule.medianMs) / baseRule.medianMs) * 100, 1)
          : 100;
      regressions.push({
        scope: "rule",
        targetId: rule.id,
        baselineValue: baseRule.medianMs,
        currentValue: rule.medianMs,
        unit: "ms",
        deltaPercent: pct,
        allowedLimit: roundMetric(allowedRuleMs),
        message: `Rule "${rule.id}" regressed from ${baseRule.medianMs}ms to ${rule.medianMs}ms (+${pct}%, limit ${roundMetric(allowedRuleMs)}ms).`,
      });
    }
  }

  return {
    passed: regressions.length === 0,
    regressions,
    newRules,
    slowestRules: report.slowestRules,
    slowestFiles: report.slowestFiles,
    tolerances,
  };
}

/**
 * Validates that updating the committed baseline carries an explicit non-trivial
 * explanation (and in git/PR CI, an explanatory commit/PR context).
 */
export function buildUpdatedBenchmarkBaseline(
  report: ScanBenchmarkReport,
  options: {
    reason: string;
    commitSha?: string;
    tolerances?: Partial<BenchmarkTolerances>;
  },
): BenchmarkBaselineFile {
  const cleanReason = (options.reason ?? "").trim();
  if (cleanReason.length < MIN_BASELINE_UPDATE_REASON_LENGTH) {
    throw new Error(
      `Baseline update requires an explicit --reason explaining the change (at least ${MIN_BASELINE_UPDATE_REASON_LENGTH} characters).`,
    );
  }

  const rules: BenchmarkBaselineFile["rules"] = {};
  for (const rule of [...report.rules].sort((a, b) => a.id.localeCompare(b.id))) {
    rules[rule.id] = {
      medianMs: rule.medianMs,
      heapDeltaKb: rule.heapDeltaKb,
    };
  }

  const files: BenchmarkBaselineFile["files"] = {};
  for (const file of [...report.files].sort((a, b) => a.id.localeCompare(b.id))) {
    files[file.id] = {
      medianMs: file.medianMs,
      lineCount: file.lineCount,
      byteSize: file.byteSize,
    };
  }

  return {
    schemaVersion: SCAN_BENCHMARK_SCHEMA_VERSION,
    updatedAt: report.generatedAt,
    updateReason: cleanReason,
    updatedFromCommit: (options.commitSha ?? "local").trim() || "local",
    corpusDigest: report.corpusDigest,
    tolerances: {
      ...DEFAULT_BENCHMARK_TOLERANCES,
      ...options.tolerances,
    },
    overall: {
      medianTotalMs: report.overall.medianTotalMs,
      scanHeapDeltaMb: report.overall.scanHeapDeltaMb,
      peakHeapUsedMb: report.overall.peakHeapUsedMb,
    },
    rules,
    files,
  };
}

export function verifyBaselineUpdateCommitPolicy(input: {
  baseJsonRaw?: string | null;
  headJsonRaw: string;
  commitMessages?: readonly string[];
  prBody?: string;
}): { ok: boolean; errors: string[] } {
  const errors: string[] = [];

  let headParsed: BenchmarkBaselineFile;
  try {
    headParsed = JSON.parse(input.headJsonRaw) as BenchmarkBaselineFile;
  } catch {
    return { ok: false, errors: ["Head scan-benchmark-baseline.json is not valid JSON."] };
  }

  const reason = (headParsed.updateReason ?? "").trim();
  if (reason.length < MIN_BASELINE_UPDATE_REASON_LENGTH) {
    errors.push(
      `scan-benchmark-baseline.json updateReason must be at least ${MIN_BASELINE_UPDATE_REASON_LENGTH} characters explaining why the baseline changed.`,
    );
  }

  if (!input.baseJsonRaw) {
    // Initial creation only requires a valid non-empty updateReason
    return { ok: errors.length === 0, errors };
  }

  const normalizedBase = JSON.stringify(JSON.parse(input.baseJsonRaw));
  const normalizedHead = JSON.stringify(headParsed);
  if (normalizedBase === normalizedHead) {
    return { ok: true, errors: [] };
  }

  const baseParsed = JSON.parse(input.baseJsonRaw) as Partial<BenchmarkBaselineFile>;
  if (reason === (baseParsed.updateReason ?? "").trim()) {
    errors.push(
      "scan-benchmark-baseline.json metrics changed without updating updateReason to explain the change.",
    );
  }

  const combinedText = [...(input.commitMessages ?? []), input.prBody ?? ""].join("\n").trim();
  if (combinedText.length > 0 && !/(baseline|benchmark|tolerance|regression)/i.test(combinedText)) {
    errors.push(
      "Modifying scan-benchmark-baseline.json requires an explicit commit message or PR description explaining the baseline update.",
    );
  }

  return { ok: errors.length === 0, errors };
}

export function loadBenchmarkBaseline(
  baselinePath: string = path.resolve(
    process.cwd(),
    "scripts/benchmarks/scan-benchmark-baseline.json",
  ),
): BenchmarkBaselineFile {
  const raw = fs.readFileSync(baselinePath, "utf8");
  return JSON.parse(raw) as BenchmarkBaselineFile;
}

export function formatBenchmarkReportMarkdown(
  report: ScanBenchmarkReport,
  comparison?: BenchmarkComparisonResult,
): string {
  const lines: string[] = [
    "### Scan Performance & Memory Benchmark",
    "",
    `- **Corpus**: ${report.totalFiles} files, ${report.totalLines} lines (${(report.totalBytes / 1024).toFixed(1)} KB), digest \`${report.corpusDigest.slice(0, 12)}\``,
    `- **Timing**: median **${report.overall.medianTotalMs}ms** (p95 ${report.overall.p95TotalMs}ms, ${report.warmupIterations} warmup + ${report.measuredIterations} measured runs)`,
    `- **Memory**: scan heap delta **${report.overall.scanHeapDeltaMb} MB** (peak heap ${report.overall.peakHeapUsedMb} MB, max RSS ${report.overall.maxRssMb} MB)`,
  ];

  if (comparison) {
    lines.push(
      `- **Gate Status**: ${comparison.passed ? "PASS" : "FAIL"} (tolerances: total +${comparison.tolerances.totalDurationRegressionPercent}% / min +${comparison.tolerances.minTotalAbsoluteDeltaMs}ms, rule +${comparison.tolerances.ruleDurationRegressionPercent}% / min +${comparison.tolerances.minRuleAbsoluteDeltaMs}ms, heap +${comparison.tolerances.peakHeapRegressionPercent}% / min +${comparison.tolerances.minHeapAbsoluteDeltaMb}MB)`,
    );
    if (comparison.regressions.length > 0) {
      lines.push("", "#### Regressions Detected");
      for (const reg of comparison.regressions) {
        lines.push(`- ${reg.message}`);
      }
    }
  }

  lines.push(
    "",
    "#### Slowest Rules",
    "| Rule ID | Median (ms) | p95 (ms) | Heap Delta (KB) | Findings |",
    "| --- | ---: | ---: | ---: | ---: |",
  );
  for (const r of report.slowestRules) {
    lines.push(
      `| \`${r.id}\` | ${r.medianMs} | ${r.p95Ms} | ${r.heapDeltaKb} | ${r.findingsCount} |`,
    );
  }

  if (report.slowestFiles.length > 0) {
    lines.push(
      "",
      "#### Slowest Files",
      "| Corpus File | Source | Lines | Median (ms) | Max (ms) |",
      "| --- | --- | ---: | ---: | ---: |",
    );
    for (const f of report.slowestFiles) {
      lines.push(
        `| \`${f.filename}\` | ${f.source} | ${f.lineCount} | ${f.medianMs} | ${f.maxMs} |`,
      );
    }
  }

  return lines.join("\n");
}

export function computeBenchmarkRunHash(report: ScanBenchmarkReport): string {
  return crypto
    .createHash("sha256")
    .update(
      JSON.stringify({
        corpusDigest: report.corpusDigest,
        ruleCount: report.rules.length,
        totalFindings: report.overall.totalFindings,
      }),
      "utf8",
    )
    .digest("hex");
}

/**
 * Verifies normalized per-rule `us/KB` benchmark throughput against baseline
 * tail latency and backtracking bounds (#3386).
 */
export function verifyRuleBenchmarkThroughput(input: {
  baselineSamples: readonly ThroughputSampleInput[];
  candidateSamples: readonly ThroughputSampleInput[];
  maxP95UsPerKbRatio?: number;
  maxSingleRunUsPerKb?: number;
  minPayloadFloorKb?: number;
}): RuleThroughputRegressionResult {
  return evaluateRuleThroughputRegression(input);
}
