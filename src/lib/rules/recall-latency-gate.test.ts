import { describe, expect, it } from "vitest";
import {
  evaluateRuleThroughputRegression,
  evaluateSeverityWeightedRecallRegression,
} from "./recall-latency-gate";
import { compareRuleSnapshotsWithRecallGate, type CorpusFindingRecord } from "./rule-regression";
import { verifyRuleBenchmarkThroughput } from "./scan-benchmark";

function makeCorpusRecord(overrides: Partial<CorpusFindingRecord>): CorpusFindingRecord {
  return {
    sampleId: "hist-1",
    ruleId: "SEC_RCE_EVAL",
    runnerId: "pattern-rules",
    runnerName: "Pattern Rules",
    matchKey: "hist-1::SEC_RCE_EVAL::app.ts::5#0",
    severity: "CRITICAL",
    type: "Code Injection",
    fileLocation: "app.ts",
    lineStart: 5,
    lineEnd: 5,
    maskedSnippet: "eval(x)",
    description: "Unsafe eval",
    ...overrides,
  };
}

describe("recall-latency-gate (#3386)", () => {
  it("fails immediately on even 1 dropped CRITICAL or pinned sample while allowing severity upgrades", () => {
    const baseline = [
      makeCorpusRecord({
        sampleId: "must-rce",
        matchKey: "must-rce::RCE::1",
        severity: "CRITICAL",
      }),
      makeCorpusRecord({
        sampleId: "up-high",
        matchKey: "up-high::XSS::2",
        severity: "HIGH",
      }),
    ];

    // Candidate retains pinned/CRITICAL sample and upgrades HIGH -> CRITICAL (must PASS!)
    const upgradedPass = evaluateSeverityWeightedRecallRegression({
      baselineFindings: baseline,
      candidateFindings: [baseline[0]!, { ...baseline[1]!, severity: "CRITICAL" }],
      pinnedCriticalSampleIds: ["must-rce"],
    });
    expect(upgradedPass.passed).toBe(true);
    expect(upgradedPass.weightedRecallScore).toBe(1);

    // Dropping 1 CRITICAL finding (< maxRemoved=3) MUST fail!
    const droppedCritical = evaluateSeverityWeightedRecallRegression({
      baselineFindings: baseline,
      candidateFindings: [baseline[1]!],
      pinnedCriticalSampleIds: ["must-rce"],
    });
    expect(droppedCritical.passed).toBe(false);
    expect(droppedCritical.status).toBe("CRITICAL_RECALL_REGRESSION");
    expect(droppedCritical.bySeverity.CRITICAL.recall).toBe(0);
  });

  it("smooths tiny payloads cleanly and flags polynomial backtracking tail outliers", () => {
    // 20-byte samples stay smooth under minPayloadFloorKb = 0.25 -> normalized denominator 256 bytes
    const baseline = Array.from({ length: 10 }, () => ({
      ruleId: "rule-regex",
      payloadBytes: 20,
      elapsedUs: 100, // 400 us/KB
    }));
    const steadyCandidate = Array.from({ length: 10 }, () => ({
      ruleId: "rule-regex",
      payloadBytes: 20,
      elapsedUs: 110, // 440 us/KB = 1.1x <= 1.35x
    }));
    expect(
      evaluateRuleThroughputRegression({
        baselineSamples: baseline,
        candidateSamples: steadyCandidate,
      }).passed,
    ).toBe(true);

    // Adversarial backtracking outlier (`6000 us` on `1024 B` -> 6000 us/KB > 5000 us/KB)
    const outlierRes = evaluateRuleThroughputRegression({
      baselineSamples: baseline,
      candidateSamples: [
        ...steadyCandidate,
        { ruleId: "rule-regex", payloadBytes: 1024, elapsedUs: 6_500 },
      ],
    });
    expect(outlierRes.passed).toBe(false);
    expect(outlierRes.regressions[0]?.code).toBe("BACKTRACKING_OUTLIER");
  });

  it("wires recall gate and throughput verification into rule-regression and scan-benchmark", () => {
    const baselineSnap = {
      ref: "main",
      corpusCount: 1,
      findings: [makeCorpusRecord({ sampleId: "crit-1", matchKey: "crit-1::R1::1#0" })],
    };
    const candidateSnap = {
      ref: "pr-branch",
      corpusCount: 1,
      findings: [],
    };
    const combined = compareRuleSnapshotsWithRecallGate({
      baseline: baselineSnap,
      candidate: candidateSnap,
      pinnedCriticalSampleIds: ["crit-1"],
    });
    // Flat threshold maxRemoved=3 would say not large, but recallGate MUST fail!
    expect(combined.report.totalRemoved).toBe(1);
    expect(combined.passed).toBe(false);
    expect(combined.recallGate.status).toBe("CRITICAL_RECALL_REGRESSION");

    const benchThroughput = verifyRuleBenchmarkThroughput({
      baselineSamples: [{ ruleId: "SEC_REDOS", payloadBytes: 2048, elapsedUs: 200 }],
      candidateSamples: [{ ruleId: "SEC_REDOS", payloadBytes: 2048, elapsedUs: 600 }],
      maxP95UsPerKbRatio: 1.5,
    });
    expect(benchThroughput.passed).toBe(false);
    expect(benchThroughput.regressions[0]?.code).toBe("P95_THROUGHPUT_REGRESSION");
  });
});
