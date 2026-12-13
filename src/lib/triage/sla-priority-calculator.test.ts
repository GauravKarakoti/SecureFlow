import { describe, expect, it } from "vitest";
import {
  calculateSlaPriority,
  evaluateFindingSla,
  evaluatePortfolioSla,
  rankFindingsBySlaPriority,
} from "./sla-escalation";

describe("sla-priority-calculator (#2760)", () => {
  const now = new Date("2026-12-10T12:00:00.000Z");

  it("computes ON_TRACK, AT_RISK, BREACHED, and EXEMPT deterministically", () => {
    const breached = calculateSlaPriority(
      {
        id: "f-crit",
        severity: "CRITICAL",
        status: "OPEN",
        createdAt: "2026-12-08T00:00:00.000Z", // 60h ago, budget 24h
      },
      now,
    );
    expect(breached.breachStatus).toBe("BREACHED");
    expect(breached.remainingBudgetPct).toBe(0);
    expect(breached.priorityScore).toBeGreaterThanOrEqual(85);

    const atRisk = calculateSlaPriority(
      {
        id: "f-high",
        severity: "HIGH",
        status: "IN_REVIEW",
        createdAt: "2026-12-07T18:00:00.000Z", // 66h ago, budget 72h -> >75%
      },
      now,
    );
    expect(atRisk.breachStatus).toBe("AT_RISK");

    const onTrack = calculateSlaPriority(
      {
        id: "f-med",
        severity: "MEDIUM",
        status: "OPEN",
        createdAt: "2026-12-10T00:00:00.000Z",
      },
      now,
    );
    expect(onTrack.breachStatus).toBe("ON_TRACK");

    const exempt = calculateSlaPriority(
      {
        id: "f-resolved",
        severity: "CRITICAL",
        status: "RESOLVED",
        createdAt: "2026-12-01T00:00:00.000Z",
      },
      now,
    );
    expect(exempt.breachStatus).toBe("EXEMPT");
    expect(exempt.priorityScore).toBe(0);
  });

  it("ranks breached findings above at-risk and exempt findings", () => {
    const ranked = rankFindingsBySlaPriority(
      [
        {
          id: "f-exempt",
          severity: "CRITICAL",
          status: "FALSE_POSITIVE",
          createdAt: "2026-12-01T00:00:00.000Z",
        },
        {
          id: "f-ontrack",
          severity: "LOW",
          status: "OPEN",
          createdAt: "2026-12-10T06:00:00.000Z",
        },
        {
          id: "f-breached",
          severity: "CRITICAL",
          status: "OPEN",
          createdAt: "2026-12-08T00:00:00.000Z",
        },
      ],
      now,
    );

    expect(ranked.map((r) => r.id)).toEqual(["f-breached", "f-ontrack", "f-exempt"]);

    const single = evaluateFindingSla(
      {
        id: "f-breached",
        severity: "CRITICAL",
        status: "OPEN",
        createdAt: "2026-12-08T00:00:00.000Z",
      },
      { now },
    );
    expect(single.priorityScore).toBeGreaterThanOrEqual(85);

    const portfolio = evaluatePortfolioSla(
      [
        {
          id: "f-breached",
          severity: "CRITICAL",
          status: "OPEN",
          createdAt: "2026-12-08T00:00:00.000Z",
        },
      ],
      { now },
    );
    expect(portfolio.prioritizedQueue?.[0].id).toBe("f-breached");
  });
});
