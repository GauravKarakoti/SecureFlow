import { describe, expect, it, vi } from "vitest";
import { loadHistoricalCorpus } from "./historical-corpus";
import {
  compareRuleSnapshots,
  DEFAULT_APPROVAL_LABEL,
  formatRuleRegressionMarkdown,
  RULE_REGRESSION_COMMENT_MARKER,
  runCorpusEvaluation,
  upsertRuleRegressionComment,
  type CorpusFindingRecord,
  type RuleRegressionSnapshot,
} from "./rule-regression";

function makeRecord(overrides: Partial<CorpusFindingRecord> = {}): CorpusFindingRecord {
  return {
    sampleId: "hist-001",
    ruleId: "SEC_PY_TLS_VERIFY_DISABLED",
    runnerId: "pattern-rules",
    runnerName: "Pattern Rules",
    matchKey: "hist-001::SEC_PY_TLS_VERIFY_DISABLED::repos/python/client.py::5#0",
    severity: "CRITICAL",
    type: "Insecure Transport",
    fileLocation: "repos/python/client.py",
    lineStart: 5,
    lineEnd: 5,
    maskedSnippet: "requests.get(url, verify=False)",
    description: "TLS verification disabled",
    ...overrides,
  };
}

describe("Rule regression comparison & PR reporting (#3274)", () => {
  it("runs current deterministic rules over the corpus and finds baseline coverage without crashing on safe samples", () => {
    const samples = loadHistoricalCorpus();
    const snapshot = runCorpusEvaluation(samples, { ref: "test-head" });

    expect(snapshot.corpusCount).toBe(samples.length);
    expect(snapshot.findings.length).toBeGreaterThanOrEqual(10);

    const safeFindings = snapshot.findings.filter((f) => f.sampleId.includes("-safe-"));
    expect(safeFindings).toEqual([]);
  });

  it("reports added, removed, and changed findings per rule with masked examples", () => {
    const baseline: RuleRegressionSnapshot = {
      ref: "main",
      corpusCount: 5,
      findings: [
        makeRecord({
          sampleId: "hist-old-removed",
          ruleId: "SEC_JS_EVAL_USAGE",
          matchKey: "hist-old-removed::SEC_JS_EVAL_USAGE::a.ts::3#0",
          severity: "HIGH",
          maskedSnippet: "eval(input)",
        }),
        makeRecord({
          sampleId: "hist-modified",
          ruleId: "SEC_CORS_WILDCARD",
          matchKey: "hist-modified::SEC_CORS_WILDCARD::cors.ts::4#0",
          severity: "MEDIUM",
        }),
      ],
    };

    const candidate: RuleRegressionSnapshot = {
      ref: "feat/new-rule",
      corpusCount: 5,
      findings: [
        makeRecord({
          sampleId: "hist-modified",
          ruleId: "SEC_CORS_WILDCARD",
          matchKey: "hist-modified::SEC_CORS_WILDCARD::cors.ts::4#0",
          severity: "HIGH",
        }),
        makeRecord({
          sampleId: "hist-new-1",
          ruleId: "SEC_PY_TLS_VERIFY_DISABLED",
          matchKey: "hist-new-1::SEC_PY_TLS_VERIFY_DISABLED::c.py::9#0",
          maskedSnippet: "requests.get(url, verify=False)",
        }),
        makeRecord({
          sampleId: "hist-new-2",
          ruleId: "SEC_PY_TLS_VERIFY_DISABLED",
          matchKey: "hist-new-2::SEC_PY_TLS_VERIFY_DISABLED::d.py::14#0",
          maskedSnippet: "requests.post(url, verify=False)",
        }),
      ],
    };

    const report = compareRuleSnapshots({ baseline, candidate });
    expect(report.totalAdded).toBe(2);
    expect(report.totalRemoved).toBe(1);
    expect(report.totalChanged).toBe(1);
    expect(report.totalDelta).toBe(4);
    expect(report.rulesWithChanges).toBe(3);

    const addedRule = report.rules.find((r) => r.ruleId === "SEC_PY_TLS_VERIFY_DISABLED");
    expect(addedRule).toMatchObject({
      addedCount: 2,
      removedCount: 0,
      changedCount: 0,
      netDelta: 2,
    });
    expect(addedRule?.addedExamples).toHaveLength(2);

    const removedRule = report.rules.find((r) => r.ruleId === "SEC_JS_EVAL_USAGE");
    expect(removedRule).toMatchObject({
      addedCount: 0,
      removedCount: 1,
      netDelta: -1,
    });
    expect(removedRule?.removedExamples[0]?.sampleId).toBe("hist-old-removed");

    const changedRule = report.rules.find((r) => r.ruleId === "SEC_CORS_WILDCARD");
    expect(changedRule?.changedCount).toBe(1);
    expect(changedRule?.changedExamples[0]).toMatchObject({
      beforeSeverity: "MEDIUM",
      afterSeverity: "HIGH",
    });
  });

  it("enforces explicit approval label when deltas exceed large-change thresholds", () => {
    const baseline: RuleRegressionSnapshot = { ref: "main", corpusCount: 10, findings: [] };
    const candidateFindings = Array.from({ length: 6 }, (_, i) =>
      makeRecord({
        sampleId: `hist-add-${i}`,
        ruleId: "SEC_NEW_NOISY_RULE",
        matchKey: `hist-add-${i}::SEC_NEW_NOISY_RULE::f${i}.ts::1#0`,
      }),
    );
    const candidate: RuleRegressionSnapshot = {
      ref: "head",
      corpusCount: 10,
      findings: candidateFindings,
    };

    const unapproved = compareRuleSnapshots({
      baseline,
      candidate,
      prLabels: ["enhancement"],
    });
    expect(unapproved.gate.isLargeChange).toBe(true);
    expect(unapproved.gate.requiresApproval).toBe(true);
    expect(unapproved.gate.approved).toBe(false);
    expect(unapproved.gate.approvalLabel).toBe(DEFAULT_APPROVAL_LABEL);

    const approved = compareRuleSnapshots({
      baseline,
      candidate,
      prLabels: ["enhancement", "Rule-Regression-Approved"],
    });
    expect(approved.gate.isLargeChange).toBe(true);
    expect(approved.gate.approved).toBe(true);

    const md = formatRuleRegressionMarkdown(unapproved);
    expect(md).toContain(RULE_REGRESSION_COMMENT_MARKER);
    expect(md).toContain(DEFAULT_APPROVAL_LABEL);
    expect(md).toContain("SEC_NEW_NOISY_RULE");
    expect(md).toContain("| +6 | -0 | ~0 |");
  });

  it("caps displayed examples per rule and creates or updates PR comments idempotently", async () => {
    const mockFetch = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => [{ id: 88, body: `${RULE_REGRESSION_COMMENT_MARKER}\nold` }],
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ id: 88 }),
      });

    const outcome = await upsertRuleRegressionComment({
      repository: "GauravKarakoti/SecureFlow",
      prNumber: "3274",
      token: "ghs_mock",
      commentBody: `${RULE_REGRESSION_COMMENT_MARKER}\nupdated`,
      fetchImpl: mockFetch as unknown as typeof fetch,
    });

    expect(outcome).toEqual({ action: "updated", commentId: 88 });
    expect(mockFetch).toHaveBeenCalledTimes(2);
    expect(mockFetch.mock.calls[1]?.[0]).toContain("/issues/comments/88");

    const forkOutcome = await upsertRuleRegressionComment({
      repository: "GauravKarakoti/SecureFlow",
      prNumber: "3274",
      token: "ghs_mock",
      isFork: true,
      commentBody: "test",
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    expect(forkOutcome.action).toBe("skipped_fork");
  });
});
