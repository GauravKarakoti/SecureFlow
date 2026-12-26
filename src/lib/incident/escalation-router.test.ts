import { describe, expect, it } from "vitest";
import { assessBlastRadiusWithSlaRouting } from "./blast-radius";
import { correlateAndRouteEscalations } from "./cross-repo-correlator";

describe("escalation-router", () => {
  const openedAt = 1_700_000_000_000;

  it("evaluates blast radius with ON_TRACK, WARN_75_PERCENT, and BREACHED_ESCALATE SLA states", () => {
    const findings = [
      {
        repositoryId: "repo-auth",
        type: "SQLI",
        severity: "CRITICAL",
        fileLocation: "src/db.ts",
      },
    ];

    const onTrack = assessBlastRadiusWithSlaRouting(findings, {
      openedAtMs: openedAt,
      nowMs: openedAt + 10 * 60_000, // SEV2 default 60m -> 16%
    });
    expect(onTrack.escalationLevel).toBe("SEV2");
    expect(onTrack.routing.slaStatus).toBe("ON_TRACK");
    expect(onTrack.routing.shouldPageOnCall).toBe(false);

    const warn75 = assessBlastRadiusWithSlaRouting(findings, {
      openedAtMs: openedAt,
      nowMs: openedAt + 46 * 60_000, // 46m / 60m -> >=75%
    });
    expect(warn75.routing.slaStatus).toBe("WARN_75_PERCENT");

    const breached = assessBlastRadiusWithSlaRouting(findings, {
      openedAtMs: openedAt,
      nowMs: openedAt + 65 * 60_000,
    });
    expect(breached.routing.slaStatus).toBe("BREACHED_ESCALATE");
    expect(breached.routing.shouldPageOnCall).toBe(true);
    expect(breached.routing.targetChannel).toBe("pagerduty-secops-p1");
  });

  it("routes correlated cross-repo SEV1 cluster to on-call pager", () => {
    const findings = [
      {
        repositoryId: "repo-1",
        type: "SECRET_EXPOSURE",
        severity: "HIGH",
        fileLocation: "src/a.ts",
        indicatorKey: "AKIA_SHARED",
      },
      {
        repositoryId: "repo-2",
        type: "SECRET_EXPOSURE",
        severity: "HIGH",
        fileLocation: "src/b.ts",
        indicatorKey: "AKIA_SHARED",
      },
      {
        repositoryId: "repo-3",
        type: "SECRET_EXPOSURE",
        severity: "HIGH",
        fileLocation: "src/c.ts",
        indicatorKey: "AKIA_SHARED",
      },
    ];

    const res = correlateAndRouteEscalations(findings, {
      openedAtMs: openedAt,
      nowMs: openedAt + 5 * 60_000,
    });
    expect(res.upgradedEscalationLevel).toBe("SEV1");
    expect(res.routing.shouldPageOnCall).toBe(true);
    expect(res.routing.targetChannel).toBe("pagerduty-secops-p1");
  });
});
