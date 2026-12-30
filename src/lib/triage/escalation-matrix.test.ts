import { describe, expect, it } from "vitest";
import { predictAndRouteSlaEscalations, resolveEscalationTarget } from "./escalation-matrix";
import { evaluatePortfolioSla } from "./sla-escalation";

describe("escalation-matrix", () => {
  it("maps severity and breach tier to deterministic escalation targets", () => {
    expect(resolveEscalationTarget("ON_TRACK", "CRITICAL")).toBe("NONE");
    expect(resolveEscalationTarget("EXEMPT", "CRITICAL")).toBe("NONE");
    expect(resolveEscalationTarget("AT_RISK", "HIGH")).toBe("TEAM_LEAD");
    expect(resolveEscalationTarget("AT_RISK", "LOW")).toBe("AUTHOR");
    expect(resolveEscalationTarget("BREACHED", "CRITICAL")).toBe("SECURITY_ONCALL");
    expect(resolveEscalationTarget("CRITICAL_BREACH", "CRITICAL")).toBe("VP_SECURITY");
  });

  it("predicts imminent SLA breaches at >=80% elapsed and excludes resolved findings via evaluatePortfolioSla", () => {
    const now = new Date("2026-12-18T12:00:00Z");
    const portfolio = evaluatePortfolioSla(
      [
        {
          id: "f-imminent-crit",
          severity: "CRITICAL", // 24h budget -> 20h elapsed = 83% -> AT_RISK
          status: "OPEN",
          createdAt: new Date("2026-12-17T16:00:00Z"),
        },
        {
          id: "f-resolved-old",
          severity: "CRITICAL",
          status: "RESOLVED",
          createdAt: new Date("2026-12-01T00:00:00Z"),
        },
        {
          id: "f-breached-crit",
          severity: "CRITICAL", // >24h elapsed
          status: "OPEN",
          createdAt: new Date("2026-12-16T00:00:00Z"),
        },
      ],
      { now, atRiskThreshold: 0.8 },
    );

    expect(portfolio.escalationRouting).toBeDefined();
    expect(portfolio.escalationRouting!.imminentBreachCount).toBe(1);
    expect(portfolio.escalationRouting!.routes.map((r) => r.findingId)).not.toContain(
      "f-resolved-old",
    );
    expect(
      portfolio.escalationRouting!.routes.find((r) => r.findingId === "f-imminent-crit")
        ?.targetRole,
    ).toBe("TEAM_LEAD");
  });

  it("supports custom warningThresholdRatio in predictAndRouteSlaEscalations", () => {
    const plan = predictAndRouteSlaEscalations(
      [
        {
          findingId: "f-1",
          severity: "HIGH",
          status: "OPEN",
          tier: "AT_RISK",
          budgetHours: 72,
          elapsedHours: 54,
          remainingHours: 18,
          overdueHours: 0,
          elapsedRatio: 0.75,
          deadlineAt: "2026-12-19T00:00:00Z",
        },
      ],
      { warningThresholdRatio: 0.7 },
    );
    expect(plan.imminentBreachCount).toBe(1);
    expect(plan.countsByTarget.TEAM_LEAD).toBe(1);
  });
});
