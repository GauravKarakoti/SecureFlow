import { describe, expect, it } from "vitest";
import { simulatePolicyPackImpact } from "./pack-impact-simulator";
import { simulatePolicyPackRollout } from "./preview-impact";

describe("pack-impact-simulator", () => {
  it("computes PASS->BLOCK regressions, BLOCK->PASS relaxations, and rule attribution counts", () => {
    const report = simulatePolicyPackImpact({
      baselineRules: [
        { id: "rule-crit", minSeverity: "CRITICAL", action: "BLOCK" },
      ],
      candidateRules: [
        { id: "rule-sqli-block", cwes: ["CWE-89"], minSeverity: "HIGH", action: "BLOCK" },
      ],
      snapshots: [
        {
          scanId: "s-1",
          prNumber: 101,
          findings: [{ id: "f1", severity: "HIGH", cwe: "CWE-89" }],
        },
        {
          scanId: "s-2",
          prNumber: 102,
          findings: [{ id: "f2", severity: "CRITICAL", cwe: "CWE-79" }],
        },
      ],
    });

    expect(report.totalScans).toBe(2);
    expect(report.flips.passToBlock).toBe(1);
    expect(report.flips.blockToPass).toBe(1);
    expect(report.flips.totalFlips).toBe(2);
    expect(report.netBlockRateDelta).toBe(0);
    expect(report.topNewlyTriggeredRules).toEqual([
      { ruleId: "rule-sqli-block", triggerCount: 1 },
    ]);
  });

  it("handles empty scan history and identical policy packs with zero flips", () => {
    const empty = simulatePolicyPackImpact({
      baselineRules: [],
      candidateRules: [{ id: "r1", minSeverity: "HIGH", action: "BLOCK" }],
      snapshots: [],
    });
    expect(empty.totalScans).toBe(0);
    expect(empty.flips.totalFlips).toBe(0);

    const identical = simulatePolicyPackRollout({
      baselineRules: [{ id: "r1", minSeverity: "HIGH", action: "BLOCK" }],
      candidateRules: [{ id: "r1", minSeverity: "HIGH", action: "BLOCK" }],
      snapshots: [{ scanId: "s-1", findings: [{ id: "f1", severity: "HIGH" }] }],
    });
    expect(identical.flips.totalFlips).toBe(0);
    expect(identical.netBlockRateDelta).toBe(0);
  });
});
