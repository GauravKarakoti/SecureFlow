import { describe, expect, it } from "vitest";
import { planDigestWithTimezoneWindow } from "./quiet-day-planner";
import { bundleDigestFindingsWeighted } from "./digest-prioritizer";

describe("quiet-window-bundler", () => {
  it("defers non-critical digests during recipient local quiet hours and allows CRITICAL bypass", () => {
    // 2026-12-27T20:00:00Z + UTC+330 (IST +5:30) => 01:30 local (inside 22..07 quiet window)
    const nowUtcMs = Date.parse("2026-12-27T20:00:00Z");
    const findings = [
      {
        id: "f-low",
        repositoryId: "repo-1",
        type: "STYLE",
        severity: "LOW",
        fileLocation: "src/a.ts",
        createdAt: "2026-12-27T19:00:00Z",
      },
    ];

    const deferred = planDigestWithTimezoneWindow(findings, {
      nowUtcMs,
      tzOffsetMinutes: 330,
      quietHours: { startHourLocal: 22, endHourLocal: 7 },
      bypassForCritical: true,
    });
    expect(deferred.window.decision).toBe("DEFER_TO_WINDOW");
    expect(deferred.window.nextEligibleAtMs).toBeGreaterThan(nowUtcMs);

    const criticalBypass = planDigestWithTimezoneWindow(
      [
        {
          id: "f-crit",
          repositoryId: "repo-1",
          type: "SQLI",
          severity: "CRITICAL",
          fileLocation: "src/db.ts",
          createdAt: "2026-12-27T19:00:00Z",
        },
      ],
      {
        nowUtcMs,
        tzOffsetMinutes: 330,
        quietHours: { startHourLocal: 22, endHourLocal: 7 },
        bypassForCritical: true,
      },
    );
    expect(criticalBypass.window.decision).toBe("CRITICAL_BYPASS");
  });

  it("bundles findings by severity weight within maxItems and computes overflowBySeverity", () => {
    const res = bundleDigestFindingsWeighted(
      [
        {
          id: "1",
          repositoryId: "r",
          type: "INFO",
          severity: "INFO",
          fileLocation: "a.ts",
          createdAt: "2026-12-27T01:00:00Z",
        },
        {
          id: "2",
          repositoryId: "r",
          type: "LOW",
          severity: "LOW",
          fileLocation: "b.ts",
          createdAt: "2026-12-27T01:00:00Z",
        },
        {
          id: "3",
          repositoryId: "r",
          type: "CRIT",
          severity: "CRITICAL",
          fileLocation: "c.ts",
          createdAt: "2026-12-27T01:00:00Z",
        },
      ],
      1,
    );

    expect(res.included).toHaveLength(1);
    expect(res.included[0].severity).toBe("CRITICAL");
    expect(res.overflowCount).toBe(2);
    expect(res.overflowBySeverity).toEqual({
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 1,
      INFO: 1,
    });
  });
});
