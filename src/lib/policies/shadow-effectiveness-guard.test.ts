import { describe, expect, it } from "vitest";
import {
  evaluateShadowBlastRadius,
  scorePolicyFalsePositiveEffectiveness,
} from "./shadow-effectiveness-guard";
import { simulateShadowPolicyBlastRadius } from "./pack-impact-simulator";
import { auditPolicySummaryEffectiveness, calculatePolicyMetrics } from "./effectiveness";

describe("shadow-mode policy-pack blast simulator & false-positive effectiveness scorer", () => {
  it("flags high PASS->BLOCK shadow rollouts as CAUTION or BLOCK_ROLLOUT", () => {
    const blocked = evaluateShadowBlastRadius(
      {
        totalScans: 10,
        baselineBlockRate: 0.1,
        candidateBlockRate: 0.7,
        netBlockRateDelta: 0.6,
        flips: { passToBlock: 6, blockToPass: 0, warnToBlock: 0, totalFlips: 6 },
        topNewlyTriggeredRules: [{ ruleId: "rule-experimental", triggerCount: 6 }],
      },
      { maxNetBlockRateDelta: 0.15, maxPassToBlockRate: 0.2, maxPassToBlockCount: 3 },
    );

    expect(blocked.verdict).toBe("BLOCK_ROLLOUT");
    expect(blocked.blastRadiusScore).toBeGreaterThanOrEqual(80);
    expect(blocked.topTriggeringRuleId).toBe("rule-experimental");

    const safe = evaluateShadowBlastRadius({
      totalScans: 10,
      baselineBlockRate: 0.2,
      candidateBlockRate: 0.2,
      netBlockRateDelta: 0,
      flips: { passToBlock: 0, blockToPass: 0, warnToBlock: 0, totalFlips: 0 },
      topNewlyTriggeredRules: [],
    });
    expect(safe.verdict).toBe("SAFE");
    expect(safe.blastRadiusScore).toBe(0);
  });

  it("scores precision, noisy thresholds, and shadow promotion recommendations", () => {
    const noisy = scorePolicyFalsePositiveEffectiveness({
      totalFindings: 5,
      falsePositiveCount: 3,
      resolvedCount: 1,
      enforcementMode: "SHADOW",
    });
    expect(noisy.status).toBe("noisy");
    expect(noisy.falsePositiveRate).toBe(60);
    expect(noisy.precisionScore).toBe(40);
    expect(noisy.recommendation).toBe("TUNE_NOISY_RULE");

    const promotable = scorePolicyFalsePositiveEffectiveness({
      totalFindings: 6,
      falsePositiveCount: 0,
      resolvedCount: 5,
      enforcementMode: "SHADOW",
    });
    expect(promotable.status).toBe("healthy");
    expect(promotable.precisionScore).toBe(100);
    expect(promotable.recommendation).toBe("PROMOTE_TO_BLOCK");
  });

  it("integrates into simulateShadowPolicyBlastRadius and calculatePolicyMetrics / auditPolicySummaryEffectiveness", () => {
    const sim = simulateShadowPolicyBlastRadius({
      baselineRules: [{ id: "r-crit", minSeverity: "CRITICAL", action: "BLOCK" }],
      candidateRules: [{ id: "r-low", minSeverity: "LOW", action: "BLOCK" }],
      snapshots: [
        { scanId: "s1", findings: [{ id: "f1", severity: "LOW" }] },
        { scanId: "s2", findings: [{ id: "f2", severity: "MEDIUM" }] },
      ],
    });
    expect(sim.report.flips.passToBlock).toBe(2);
    expect(sim.blastAssessment.verdict).toBe("BLOCK_ROLLOUT");

    const metrics = calculatePolicyMetrics(
      [
        {
          id: "pol-sql",
          name: "SQL Injection",
          description: "Detect SQLi",
          severity: "CRITICAL",
          isDefault: true,
          enforcementMode: "SHADOW",
        },
      ],
      new Map([["pol-sql", true]]),
      [
        {
          id: "f1",
          type: "VULNERABILITY",
          severity: "CRITICAL",
          fileLocation: "src/db.ts",
          explanation: "SQL Injection in query",
          createdAt: new Date("2026-12-01T00:00:00Z"),
          fingerprint: "fp1",
          isShadow: true,
          triage: {
            status: "FALSE_POSITIVE",
            dismissalReason: "FALSE_POSITIVE",
            createdAt: new Date("2026-12-01T00:00:00Z"),
            resolvedAt: null,
            updatedAt: new Date("2026-12-01T01:00:00Z"),
          },
        },
        {
          id: "f2",
          type: "VULNERABILITY",
          severity: "CRITICAL",
          fileLocation: "src/db.ts",
          explanation: "SQL Injection in query",
          createdAt: new Date("2026-12-02T00:00:00Z"),
          fingerprint: "fp2",
          isShadow: true,
          triage: {
            status: "FALSE_POSITIVE",
            dismissalReason: "FALSE_POSITIVE",
            createdAt: new Date("2026-12-02T00:00:00Z"),
            resolvedAt: null,
            updatedAt: new Date("2026-12-02T01:00:00Z"),
          },
        },
        {
          id: "f3",
          type: "VULNERABILITY",
          severity: "CRITICAL",
          fileLocation: "src/db.ts",
          explanation: "SQL Injection in query",
          createdAt: new Date("2026-12-03T00:00:00Z"),
          fingerprint: "fp3",
          isShadow: true,
          triage: null,
        },
      ],
      30,
    );

    expect(metrics.policies[0]?.status).toBe("noisy");
    const rolloutAudit = auditPolicySummaryEffectiveness(metrics);
    expect(rolloutAudit[0]?.recommendation).toBe("TUNE_NOISY_RULE");
    expect(rolloutAudit[0]?.precisionScore).toBe(33);
  });
});
