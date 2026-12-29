import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { getScanBenchmarkCorpus } from "./benchmark-corpus";
import {
  buildUpdatedBenchmarkBaseline,
  evaluateBenchmarkAgainstBaseline,
  formatBenchmarkReportMarkdown,
  loadBenchmarkBaseline,
  PARSER_BENCHMARK_RULE_ID,
  runScanBenchmark,
  verifyBaselineUpdateCommitPolicy,
} from "./scan-benchmark";
import { REGISTERED_RULE_RUNNERS, type RegisteredRuleRunner } from "./registry";
import { parseBenchmarkCliArgs } from "../../../scripts/benchmark-scans";

describe("Scan performance & memory benchmark (#3268)", () => {
  it("builds a deterministic corpus mixing large synthetic and open-source diffs", () => {
    const c1 = getScanBenchmarkCorpus();
    const c2 = getScanBenchmarkCorpus();

    expect(c1.corpusDigest).toBe(c2.corpusDigest);
    expect(c1.totalFiles).toBeGreaterThanOrEqual(8);
    expect(c1.totalLines).toBeGreaterThan(5000);
    expect(c1.entries.some((e) => e.source === "synthetic")).toBe(true);
    expect(c1.entries.some((e) => e.source === "open-source")).toBe(true);
  });

  it("records deterministic per-rule and per-file timings and ranks slowest rules and files", () => {
    const corpus = getScanBenchmarkCorpus();
    const fastRunner: RegisteredRuleRunner = {
      id: "fast-rule",
      name: "Fast Rule",
      moduleFile: "fast-rule.ts",
      run: () => [],
    };
    const slowerRunner: RegisteredRuleRunner = {
      id: "slower-rule",
      name: "Slower Rule",
      moduleFile: "slower-rule.ts",
      run: (files) => {
        let count = 0;
        for (const f of files) {
          count += (f.patch ?? "").split("\n").length;
        }
        return count > 0 ? [] : [];
      },
    };

    const report = runScanBenchmark({
      corpus: {
        ...corpus,
        entries: corpus.entries.slice(0, 3),
        totalFiles: 3,
      },
      runners: [fastRunner, slowerRunner],
      warmupIterations: 1,
      iterations: 2,
      topSlowCount: 5,
    });

    expect(report.rules.map((r) => r.id)).toEqual([
      PARSER_BENCHMARK_RULE_ID,
      "fast-rule",
      "slower-rule",
    ]);
    expect(report.slowestRules.length).toBe(3);
    expect(report.slowestRules[0].medianMs).toBeGreaterThanOrEqual(report.slowestRules[1].medianMs);
    expect(report.slowestFiles.length).toBe(3);
    expect(report.slowestFiles[0].medianMs).toBeGreaterThanOrEqual(report.slowestFiles[1].medianMs);

    const markdown = formatBenchmarkReportMarkdown(report);
    expect(markdown).toContain("#### Slowest Rules");
    expect(markdown).toContain("#### Slowest Files");
    expect(markdown).toContain(corpus.entries[0].file.filename);
  });

  it("flags total duration, per-rule duration, heap delta, and corpus digest regressions against baseline", () => {
    const corpus = getScanBenchmarkCorpus();
    const report = runScanBenchmark({
      corpus: { ...corpus, entries: corpus.entries.slice(0, 2), totalFiles: 2 },
      runners: REGISTERED_RULE_RUNNERS.slice(0, 2),
      warmupIterations: 1,
      iterations: 2,
    });

    const baseline = buildUpdatedBenchmarkBaseline(report, {
      reason: "Test baseline created for regression threshold validation",
      commitSha: "abc1234",
    });

    expect(evaluateBenchmarkAgainstBaseline(report, baseline).passed).toBe(true);

    // Total regression
    const slowTotal = {
      ...report,
      overall: { ...report.overall, medianTotalMs: report.overall.medianTotalMs + 600 },
    };
    const totalRes = evaluateBenchmarkAgainstBaseline(slowTotal, baseline);
    expect(totalRes.passed).toBe(false);
    expect(totalRes.regressions.some((r) => r.scope === "overall")).toBe(true);

    // Single rule regression
    const slowRuleReport = {
      ...report,
      rules: report.rules.map((r, idx) =>
        idx === 1 ? { ...r, medianMs: r.medianMs * 4 + 120 } : r,
      ),
    };
    const ruleRes = evaluateBenchmarkAgainstBaseline(slowRuleReport, baseline);
    expect(ruleRes.passed).toBe(false);
    expect(
      ruleRes.regressions.some((r) => r.scope === "rule" && r.targetId === report.rules[1].id),
    ).toBe(true);

    // Heap delta regression
    const heavyMemReport = {
      ...report,
      overall: { ...report.overall, scanHeapDeltaMb: report.overall.scanHeapDeltaMb + 80 },
    };
    const memRes = evaluateBenchmarkAgainstBaseline(heavyMemReport, baseline);
    expect(memRes.passed).toBe(false);
    expect(memRes.regressions.some((r) => r.scope === "memory")).toBe(true);

    // Corpus digest drift
    const driftRes = evaluateBenchmarkAgainstBaseline(
      { ...report, corpusDigest: "0".repeat(64) },
      baseline,
    );
    expect(driftRes.passed).toBe(false);
    expect(driftRes.regressions.some((r) => r.scope === "corpus")).toBe(true);
  });

  it("requires an explicit commit and explanation to update the stored baseline", () => {
    const corpus = getScanBenchmarkCorpus();
    const report = runScanBenchmark({
      corpus: { ...corpus, entries: corpus.entries.slice(0, 1), totalFiles: 1 },
      runners: REGISTERED_RULE_RUNNERS.slice(0, 1),
      warmupIterations: 0,
      iterations: 1,
    });

    expect(() => buildUpdatedBenchmarkBaseline(report, { reason: "too short" })).toThrow(
      /--reason/,
    );

    const base = buildUpdatedBenchmarkBaseline(report, {
      reason: "Initial committed baseline for main branch scans",
    });
    const unchangedReasonHead = {
      ...base,
      overall: { ...base.overall, medianTotalMs: base.overall.medianTotalMs + 20 },
    };

    const staleReasonCheck = verifyBaselineUpdateCommitPolicy({
      baseJsonRaw: JSON.stringify(base),
      headJsonRaw: JSON.stringify(unchangedReasonHead),
      commitMessages: ["update benchmark baseline after optimizing regex"],
    });
    expect(staleReasonCheck.ok).toBe(false);

    const validHead = buildUpdatedBenchmarkBaseline(report, {
      reason: "Re-baselined after parser optimization reduced allocations",
    });
    const missingCommitExplanation = verifyBaselineUpdateCommitPolicy({
      baseJsonRaw: JSON.stringify(base),
      headJsonRaw: JSON.stringify(validHead),
      commitMessages: ["chore: misc cleanup"],
      prBody: "Small refactor",
    });
    expect(missingCommitExplanation.ok).toBe(false);

    const validCommit = verifyBaselineUpdateCommitPolicy({
      baseJsonRaw: JSON.stringify(base),
      headJsonRaw: JSON.stringify(validHead),
      commitMessages: ["perf(scanner): update benchmark baseline after parser optimization"],
    });
    expect(validCommit.ok).toBe(true);
  });

  it("keeps scripts/benchmarks/scan-benchmark-baseline.json aligned with the current corpus and CLI flags", () => {
    const baselinePath = path.resolve(
      process.cwd(),
      "scripts/benchmarks/scan-benchmark-baseline.json",
    );
    expect(fs.existsSync(baselinePath)).toBe(true);
    const baseline = loadBenchmarkBaseline(baselinePath);
    const corpus = getScanBenchmarkCorpus();

    expect(baseline.corpusDigest).toBe(corpus.corpusDigest);
    expect(baseline.updateReason.length).toBeGreaterThanOrEqual(15);
    expect(Object.keys(baseline.rules)).toContain(PARSER_BENCHMARK_RULE_ID);
    for (const runner of REGISTERED_RULE_RUNNERS) {
      expect(baseline.rules[runner.id]).toBeDefined();
    }

    const cliParsed = parseBenchmarkCliArgs([
      "--check",
      "--check-baseline-policy",
      "--iterations=5",
      "--warmup=2",
    ]);
    expect(cliParsed.check).toBe(true);
    expect(cliParsed.checkBaselinePolicy).toBe(true);
    expect(cliParsed.iterations).toBe(5);
    expect(cliParsed.warmup).toBe(2);
  });
});
