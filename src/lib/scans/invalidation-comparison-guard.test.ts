import { describe, expect, it } from "vitest";
import { evaluateCacheTupleKeyValidity } from "./cache-invalidation-matrix";
import { compareScansWithEpochGuard } from "./comparison";

describe("invalidation-comparison-guard", () => {
  it("invalidates cached scan tuples on ruleEngineVersion, policyHash, or SHA drift", () => {
    const base = {
      commitSha: "abc123",
      ruleEngineVersion: "v2.1.0",
      policyHash: "pol-1",
      targetBranch: "main",
    };

    expect(evaluateCacheTupleKeyValidity(base, { ...base })).toEqual({
      status: "CACHE_HIT",
      valid: true,
      reasons: [],
    });

    const drifted = evaluateCacheTupleKeyValidity(base, {
      ...base,
      ruleEngineVersion: "v2.2.0",
      policyHash: "pol-2",
    });
    expect(drifted.status).toBe("CACHE_MISS");
    expect(drifted.reasons).toEqual(["RULE_VERSION_CHANGED", "POLICY_HASH_CHANGED"]);
  });

  it("blocks cross-scan comparison when rule-engine epochs mismatch", () => {
    const baseScan = {
      id: "s1",
      headSha: "111",
      createdAt: "2026-12-28T00:00:00Z",
      ruleEngineVersion: "v2.1.0",
      policyHash: "pol-1",
      findings: [],
    };
    const targetScan = {
      id: "s2",
      headSha: "222",
      createdAt: "2026-12-29T00:00:00Z",
      ruleEngineVersion: "v2.2.0",
      policyHash: "pol-1",
      findings: [],
    };

    const mismatch = compareScansWithEpochGuard(baseScan, targetScan);
    expect(mismatch.isComparable).toBe(false);
    expect(mismatch.incomparableReason).toContain("INCOMPATIBLE_EPOCHS");

    const compatible = compareScansWithEpochGuard(baseScan, {
      ...targetScan,
      ruleEngineVersion: "v2.1.0",
    });
    expect(compatible.isComparable).toBe(true);
  });
});
