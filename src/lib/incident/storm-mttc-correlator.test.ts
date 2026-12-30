import { describe, expect, it } from "vitest";
import {
  coalesceIncidentAlertStorm,
  computeIncidentVelocityStats,
} from "./storm-mttc-correlator";
import { correlateAndCoalesceIncidentStream } from "./cross-repo-correlator";
import { routeEscalationWithVelocityAudit } from "./escalation-router";

describe("cross-repo MTTD/MTTC anomaly correlator & alert-storm deduplication damper (#3372)", () => {
  it("coalesces burst alerts sharing an indicator while breaking suppression on severity jump", () => {
    const base = 1_760_000_000_000;
    const result = coalesceIncidentAlertStorm(
      [
        {
          eventId: "e1",
          indicatorKey: "CVE-2026-1001",
          repositoryId: "repo-a",
          escalationLevel: "SEV3",
          detectedAtMs: base,
        },
        {
          eventId: "e2",
          indicatorKey: "CVE-2026-1001",
          repositoryId: "repo-b",
          escalationLevel: "SEV3",
          detectedAtMs: base + 10_000,
        },
        {
          eventId: "e3",
          indicatorKey: "CVE-2026-1001",
          repositoryId: "repo-c",
          escalationLevel: "SEV1",
          detectedAtMs: base + 20_000,
        },
      ],
      { burstWindowMs: 60_000 },
    );

    expect(result.dispatchedClusters).toHaveLength(2);
    expect(result.totalSuppressedEvents).toBe(1);
    expect(result.dispatchedClusters[0]?.suppressedChildIds).toEqual(["e2"]);
    expect(result.dispatchedClusters[1]?.suppressionBrokenBySeverityJump).toBe(true);
    expect(result.dispatchedClusters[1]?.affectedRepos).toEqual(["repo-a", "repo-b", "repo-c"]);
  });

  it("computes p50/p95 MTTD/MTTC and flags active SEV1/SEV2 containment SLA regressions", () => {
    const t0 = 1_760_000_000_000;
    const stats = computeIncidentVelocityStats(
      [
        {
          id: "inc-1",
          escalationLevel: "SEV2",
          exposedAtMs: t0,
          detectedAtMs: t0 + 10 * 60_000,
          containedAtMs: t0 + 30 * 60_000,
        },
        {
          id: "inc-2",
          escalationLevel: "SEV1",
          exposedAtMs: t0,
          detectedAtMs: t0 + 20 * 60_000,
          containedAtMs: null,
        },
      ],
      t0 + 60 * 60_000,
      { sev1ContainSlaMinutes: 30 },
    );

    expect(stats.mttdSampleCount).toBe(2);
    expect(stats.mttcSampleCount).toBe(1);
    expect(stats.p50MttdMinutes).toBe(15);
    expect(stats.p50MttcMinutes).toBe(20);
    expect(stats.activeUncontainedCount).toBe(1);
    expect(stats.activeCriticalBreachCount).toBe(1);
    expect(stats.containmentRegressionDetected).toBe(true);
  });

  it("integrates into cross-repo-correlator and escalation-router", () => {
    const base = 1_760_000_000_000;
    const res = correlateAndCoalesceIncidentStream(
      [
        { repositoryId: "r1", type: "SCA", severity: "HIGH", fileLocation: "a", indicatorKey: "GHSA-1" },
        { repositoryId: "r2", type: "SCA", severity: "HIGH", fileLocation: "b", indicatorKey: "GHSA-1" },
        { repositoryId: "r3", type: "SCA", severity: "HIGH", fileLocation: "c", indicatorKey: "GHSA-1" },
      ],
      [
        { eventId: "a1", indicatorKey: "GHSA-1", repositoryId: "r1", escalationLevel: "SEV1", detectedAtMs: base },
        { eventId: "a2", indicatorKey: "GHSA-1", repositoryId: "r2", escalationLevel: "SEV1", detectedAtMs: base + 5_000 },
      ],
    );
    expect(res.upgradedEscalationLevel).toBe("SEV1");
    expect(res.storm.dispatchedClusters).toHaveLength(1);
    expect(res.storm.totalSuppressedEvents).toBe(1);

    const routed = routeEscalationWithVelocityAudit({
      escalationLevel: "SEV1",
      openedAtMs: base,
      nowMs: base + 20 * 60_000,
      history: [{ id: "h1", escalationLevel: "SEV1", detectedAtMs: base, containedAtMs: null }],
    });
    expect(routed.decision.shouldPageOnCall).toBe(true);
    expect(routed.velocity.activeUncontainedCount).toBe(1);
  });
});
