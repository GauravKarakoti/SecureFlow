import { describe, expect, it } from "vitest";
import { evaluateBaselineDiffWithLineDrift } from "./baseline-diff";
import { evaluateBaselinePromotionWithQuorumCheck } from "./promotion-guard";

describe("drift-promotion-guard", () => {
  it("isolates line-shifted findings by stable fingerprint without flagging regressions", () => {
    const baseline = [
      {
        fingerprint: "fp-sql-1",
        type: "SQLI",
        severity: "HIGH",
        fileLocation: "src/db.ts",
        lineStart: 12,
      },
      {
        fingerprint: "fp-old-2",
        type: "XSS",
        severity: "LOW",
        fileLocation: "src/ui.ts",
        lineStart: 5,
      },
    ];
    const current = [
      {
        fingerprint: "fp-sql-1",
        type: "SQLI",
        severity: "HIGH",
        fileLocation: "src/db.ts",
        lineStart: 28,
      },
      {
        fingerprint: "fp-new-3",
        type: "SSRF",
        severity: "MEDIUM",
        fileLocation: "src/net.ts",
        lineStart: 40,
      },
    ];

    const res = evaluateBaselineDiffWithLineDrift(baseline, current);
    expect(res.lineDrift.lineShifted).toHaveLength(1);
    expect(res.lineDrift.lineShifted[0]).toMatchObject({ previousLine: 12, currentLine: 28 });
    expect(res.lineDrift.newRegressions).toHaveLength(1);
    expect(res.lineDrift.resolved).toHaveLength(1);
  });

  it("blocks promotion when untriaged CRITICAL findings exist or reviewer quorum is unmet", () => {
    const now = 1_700_000_000_000;
    const candidate = [
      {
        fingerprint: "fp-crit",
        type: "RCE",
        severity: "CRITICAL",
        fileLocation: "src/exec.ts",
        triaged: false,
      },
    ];

    const blockedCrit = evaluateBaselinePromotionWithQuorumCheck(
      {
        sourceBranch: "main",
        targetBranch: "main",
        baselineFindings: [],
        candidateFindings: candidate,
      },
      [{ reviewerId: "alice", approvedAtMs: now - 1000 }],
      { requiredApprovals: 2, nowMs: now },
    );
    expect(blockedCrit.quorum.allowed).toBe(false);
    expect(blockedCrit.quorum.reasons).toEqual(["PROMOTION_BLOCKED_CRITICAL", "QUORUM_NOT_MET"]);

    const approved = evaluateBaselinePromotionWithQuorumCheck(
      {
        sourceBranch: "main",
        targetBranch: "main",
        baselineFindings: [{ ...candidate[0], triaged: true }],
        candidateFindings: [{ ...candidate[0], triaged: true }],
      },
      [
        { reviewerId: "alice", approvedAtMs: now - 1000 },
        { reviewerId: "bob", approvedAtMs: now - 500 },
      ],
      { requiredApprovals: 2, nowMs: now },
    );
    expect(approved.quorum.allowed).toBe(true);
    expect(approved.approved).toBe(true);
  });
});
