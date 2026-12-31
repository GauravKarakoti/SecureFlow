import { describe, expect, it } from "vitest";
import { detectDismissalDriftAnomaly, resolveTriageVoteQuorum } from "./quorum-drift-guard";
import { resolveFindingTriageVoteQuorum } from "./approval-workflow";
import { evaluateEscalationWithTriageHealth } from "./sla-escalation";

describe("quorum-drift-guard (#3390)", () => {
  it("fails safe on tied/conflicting verdicts and deduplicates single reviewer repeat votes", () => {
    // Same reviewer switches verdict twice; only latest timestamp must count!
    const deduped = resolveTriageVoteQuorum(
      [
        { reviewerId: "rev-1", role: "SECURITY_LEAD", verdict: "FALSE_POSITIVE", votedAtMs: 1_000 },
        { reviewerId: "rev-1", role: "SECURITY_LEAD", verdict: "CONFIRM", votedAtMs: 2_000 },
        { reviewerId: "rev-v", role: "VIEWER", verdict: "FALSE_POSITIVE", votedAtMs: 3_000 },
      ],
      { requiredWeight: 2, severity: "CRITICAL" },
    );
    expect(deduped.status).toBe("RESOLVED");
    expect(deduped.resolvedVerdict).toBe("CONFIRM");
    expect(deduped.ignoredViewerVoteCount).toBe(1);
    expect(deduped.weightsByVerdict.CONFIRM).toBe(2);

    // Opposing EQUAL weight (SECURITY_LEAD CONFIRM vs SECURITY_LEAD FALSE_POSITIVE) must tiebreak!
    const tie = resolveTriageVoteQuorum([
      { reviewerId: "lead-a", role: "SECURITY_LEAD", verdict: "FALSE_POSITIVE", votedAtMs: 100 },
      { reviewerId: "lead-b", role: "SECURITY_LEAD", verdict: "CONFIRM", votedAtMs: 200 },
    ]);
    expect(tie.status).toBe("PENDING_APPSEC_TIEBREAK");
    expect(tie.allowDismissal).toBe(false);
    expect(tie.requiresAppSecTiebreak).toBe(true);
  });

  it("flags rapid sub-10s rubber-stamp dismissals and critical dismissal spikes", () => {
    const healthy = detectDismissalDriftAnomaly([
      { severity: "MEDIUM", outcome: "CONFIRM", decisionLatencyMs: 35_000 },
      { severity: "HIGH", outcome: "CONFIRM", decisionLatencyMs: 42_000 },
      { severity: "CRITICAL", outcome: "CONFIRM", decisionLatencyMs: 55_000 },
    ]);
    expect(healthy.status).toBe("HEALTHY");
    expect(healthy.requireSecondarySignOff).toBe(false);

    const rubberStamp = detectDismissalDriftAnomaly([
      { severity: "CRITICAL", outcome: "FALSE_POSITIVE", decisionLatencyMs: 2_500 },
      { severity: "HIGH", outcome: "FALSE_POSITIVE", decisionLatencyMs: 4_000 },
      { severity: "HIGH", outcome: "FALSE_POSITIVE", decisionLatencyMs: 18_000 },
    ]);
    expect(rubberStamp.status).toBe("REQUIRE_SECONDARY_SIGN_OFF");
    expect(rubberStamp.anomalyDetected).toBe(true);
    expect(rubberStamp.rapidDismissalCount).toBe(2);
    expect(rubberStamp.criticalHighDismissalRatio).toBe(1);
  });

  it("wires quorum conflict resolution into approval-workflow and drift health into sla-escalation", () => {
    const workflowDecision = resolveFindingTriageVoteQuorum(
      [
        { reviewerId: "t1", role: "TRIAGER", verdict: "FALSE_POSITIVE", votedAtMs: 10 },
        { reviewerId: "s1", role: "SECURITY_LEAD", verdict: "CONFIRM", votedAtMs: 20 },
      ],
      { severity: "CRITICAL" },
    );
    expect(workflowDecision.allowDismissal).toBe(false);
    expect(workflowDecision.requiresAppSecTiebreak).toBe(true);

    const now = new Date("2026-12-30T12:00:00.000Z");
    const slaHealth = evaluateEscalationWithTriageHealth(
      [{ id: "f-crit", severity: "CRITICAL", createdAt: "2026-12-28T00:00:00.000Z" }],
      {
        now,
        triageHistory: [
          { severity: "CRITICAL", outcome: "FALSE_POSITIVE", decisionLatencyMs: 1_200 },
          { severity: "HIGH", outcome: "FALSE_POSITIVE", decisionLatencyMs: 20_000 },
          { severity: "HIGH", outcome: "FALSE_POSITIVE", decisionLatencyMs: 30_000 },
        ],
        pendingVoteQuorums: [workflowDecision],
      },
    );
    expect(slaHealth.requireAppSecSecondaryReview).toBe(true);
    expect(slaHealth.quorumDeadlockCount).toBe(1);
    expect(slaHealth.dismissalDrift.anomalyDetected).toBe(true);
  });
});
