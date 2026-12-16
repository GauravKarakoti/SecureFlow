import { describe, expect, it } from "vitest";
import type { ScanFinding } from "./scanner";
import { evaluatePolicyQuorum, resolveQuorumVotes } from "./policy-quorum";

function finding(overrides: Partial<ScanFinding> = {}): ScanFinding {
  return {
    type: "Vulnerability",
    severity: "MEDIUM",
    description: "Test finding",
    fileLocation: "src/app.ts",
    codeSnippet: "x()",
    confidence: "HIGH",
    ...overrides,
  };
}

describe("policy-quorum (#2621)", () => {
  it("computes weighted risk scores, hard-block CWEs, and threshold triggers", () => {
    const res = evaluatePolicyQuorum(
      [
        finding({ severity: "HIGH", confidence: "HIGH", cwe: "CWE-89" }),
        finding({ severity: "LOW", confidence: "LOW", verificationStatus: "UNVERIFIED" }),
      ],
      { blockThreshold: 50, reviewThreshold: 15 },
    );

    expect(res.decision).toBe("BLOCKED");
    expect(res.totalWeightedRisk).toBe(20);
    expect(res.blockingCwes).toEqual(["CWE-89"]);
    expect(res.triggeredThresholds).toContain("hardBlockCwes:CWE-89");
  });

  it("resolves multi-rule quorum votes with deterministic tie-breaking and override trails", () => {
    expect(
      resolveQuorumVotes([
        { ruleId: "r1", decision: "PASS", weight: 2 },
        { ruleId: "r2", decision: "BLOCKED", weight: 2 },
      ]),
    ).toBe("BLOCKED");

    const res = evaluatePolicyQuorum([finding({ severity: "MEDIUM", confidence: "HIGH" })], {
      reviewThreshold: 5,
      overrideDecision: "PASS",
      overrideReason: "Accepted risk for test fixture",
    });
    expect(res.decision).toBe("PASS");
    expect(res.overrideAuditTrail).toContain("Overridden from REVIEW REQUIRED to PASS");
  });
});
