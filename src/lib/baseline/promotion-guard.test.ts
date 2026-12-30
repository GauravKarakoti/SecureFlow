import { describe, expect, it } from "vitest";
import { evaluateBaselinePromotion } from "./promotion-guard";
import { evaluateBaselineDiff, type BaselineFindingLike } from "./baseline-diff";

function finding(
  id: string,
  severity: BaselineFindingLike["severity"] = "MEDIUM",
): BaselineFindingLike {
  return {
    fingerprint: `fp-${id}`,
    type: "SECURITY_FINDING",
    description: `Finding ${id}`,
    severity,
    fileLocation: `src/file-${id}.ts`,
    lineStart: 10,
  };
}

describe("promotion-guard", () => {
  it("approves clean protected-branch promotion and initial baseline creation", () => {
    const initial = evaluateBaselinePromotion({
      sourceBranch: "refs/heads/main",
      targetBranch: "main",
      baselineFindings: [],
      candidateFindings: [finding("1", "LOW")],
    });
    expect(initial.decision).toBe("APPROVED");
    expect(initial.approved).toBe(true);
    expect(initial.isInitialBaseline).toBe(true);

    const steady = evaluateBaselinePromotion({
      sourceBranch: "main",
      targetBranch: "main",
      baselineFindings: [finding("1"), finding("2"), finding("3"), finding("4")],
      candidateFindings: [
        finding("1"),
        finding("2"),
        finding("3"),
        finding("4"),
        finding("5", "LOW"),
      ],
      policy: { maxDriftRatio: 0.3 },
    });
    expect(steady.decision).toBe("APPROVED");
    expect(steady.driftRatio).toBe(0.25);
  });

  it("blocks feature branches and regression-heavy snapshots", () => {
    const branchBlocked = evaluateBaselinePromotion({
      sourceBranch: "feat/my-pr",
      targetBranch: "main",
      baselineFindings: [finding("1")],
      candidateFindings: [finding("1")],
    });
    expect(branchBlocked.decision).toBe("BLOCKED_BRANCH_POLICY");
    expect(branchBlocked.approved).toBe(false);

    const regressionBlocked = evaluateBaselinePromotion({
      sourceBranch: "main",
      targetBranch: "main",
      baselineFindings: [finding("1", "LOW")],
      candidateFindings: [finding("1", "LOW"), finding("2", "CRITICAL")],
    });
    expect(regressionBlocked.decision).toBe("BLOCKED_REGRESSION");
    expect(regressionBlocked.approved).toBe(false);
  });

  it("blocks promotion when fingerprint drift ratio exceeds threshold and wires into evaluateBaselineDiff", () => {
    const driftBlocked = evaluateBaselinePromotion({
      sourceBranch: "main",
      targetBranch: "main",
      baselineFindings: [finding("1"), finding("2")],
      candidateFindings: [finding("3", "LOW"), finding("4", "LOW")],
      policy: { maxDriftRatio: 0.25 },
    });
    expect(driftBlocked.decision).toBe("BLOCKED_DRIFT");
    expect(driftBlocked.driftRatio).toBe(2);

    const diffWithGate = evaluateBaselineDiff(
      [finding("1"), finding("2")],
      [finding("1"), finding("2")],
      { promotionContext: { sourceBranch: "main", targetBranch: "main" } },
    );
    expect(diffWithGate.promotion?.decision).toBe("APPROVED");
  });
});
