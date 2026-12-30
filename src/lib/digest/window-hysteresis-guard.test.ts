import { describe, expect, it } from "vitest";
import {
  computeDigestStateFingerprint,
  computeTimezoneDigestWindow,
  evaluateZeroDeltaDigestHysteresis,
  getZonedCalendarParts,
  resolveValidIanaTimeZone,
} from "./window-hysteresis-guard";
import { summarizeAndFingerprintDigest } from "./digest-prioritizer";
import {
  evaluateDigestQuietWeekHysteresis,
  resolveUserDigestWindow,
} from "./digest-service";

describe("timezone-aligned weekly digest window & zero-activity suppression hysteresis (#3368)", () => {
  it("aligns DST spring-forward (167h) and fall-back (169h) weeks cleanly to local Monday 08:00", () => {
    expect(resolveValidIanaTimeZone("Invalid/Zone")).toEqual({
      timeZone: "UTC",
      fellBackToUtc: true,
    });

    // US Spring forward occurs 2026-03-08 02:00 EST -> EDT
    const springNow = new Date("2026-03-10T15:00:00Z"); // Tuesday after spring-forward Monday 2026-03-09
    const springWin = computeTimezoneDigestWindow({
      now: springNow,
      timeZone: "America/New_York",
      anchorWeekday: 1,
      anchorHourLocal: 8,
    });
    expect(springWin.durationHours).toBe(167);
    const springStartLocal = getZonedCalendarParts(springWin.startDate, "America/New_York");
    const springEndLocal = getZonedCalendarParts(springWin.endDate, "America/New_York");
    expect(springStartLocal.weekday).toBe(1);
    expect(springStartLocal.hour).toBe(8);
    expect(springEndLocal.weekday).toBe(1);
    expect(springEndLocal.hour).toBe(8);

    // US Fall back occurs 2026-11-01 02:00 EDT -> EST
    const fallNow = new Date("2026-11-03T15:00:00Z");
    const fallWin = computeTimezoneDigestWindow({
      now: fallNow,
      timeZone: "America/New_York",
      anchorWeekday: 1,
      anchorHourLocal: 8,
    });
    expect(fallWin.durationHours).toBe(169);
  });

  it("suppresses consecutive zero-delta weeks up to maxSilentWeeks and triggers heartbeat or SLA override", () => {
    const quietState = {
      newFindingsCount: 0,
      dismissedFindingsCount: 0,
      resolvedFindingsCount: 0,
      blockedPrsCount: 0,
      slaBreachedCount: 0,
      topItems: [{ dedupeKey: "r1::fp1", severity: "MEDIUM", slaBreached: false }],
    };
    const fp = computeDigestStateFingerprint(quietState);

    const skipped1 = evaluateZeroDeltaDigestHysteresis({
      state: quietState,
      previousFingerprint: fp,
      consecutiveSkippedWeeks: 0,
      maxSilentWeeks: 3,
    });
    expect(skipped1.shouldDispatch).toBe(false);
    expect(skipped1.status).toBe("SUPPRESSED_QUIET_WEEK");
    expect(skipped1.nextConsecutiveSkippedWeeks).toBe(1);

    const heartbeat = evaluateZeroDeltaDigestHysteresis({
      state: quietState,
      previousFingerprint: fp,
      consecutiveSkippedWeeks: 2,
      maxSilentWeeks: 3,
    });
    expect(heartbeat.shouldDispatch).toBe(true);
    expect(heartbeat.status).toBe("HEARTBEAT_REMINDER");
    expect(heartbeat.nextConsecutiveSkippedWeeks).toBe(0);

    const slaFlip = evaluateZeroDeltaDigestHysteresis({
      state: { ...quietState, slaBreachedCount: 1 },
      previousFingerprint: fp,
      consecutiveSkippedWeeks: 1,
      maxSilentWeeks: 4,
    });
    expect(slaFlip.shouldDispatch).toBe(true);
    expect(slaFlip.status).toBe("SLA_OVERRIDE");
  });

  it("integrates into digest-prioritizer and digest-service runtime helpers", () => {
    const summary = summarizeAndFingerprintDigest([
      {
        id: "f1",
        repositoryId: "repo-1",
        fingerprint: "abc",
        type: "SECRET",
        severity: "CRITICAL",
        fileLocation: "src/env.ts",
        createdAt: new Date("2026-12-01T10:00:00Z"),
        slaBreached: true,
      },
    ]);
    expect(summary.totalUniqueFindings).toBe(1);
    expect(summary.fingerprint).toMatch(/^[a-f0-9]{64}$/);

    const win = resolveUserDigestWindow({
      now: new Date("2026-12-29T12:00:00Z"),
      timeZone: "Europe/London",
    });
    expect(win.durationHours).toBe(168);

    const hysteresis = evaluateDigestQuietWeekHysteresis({
      state: {
        newFindingsCount: 0,
        dismissedFindingsCount: 0,
        resolvedFindingsCount: 0,
        blockedPrsCount: 0,
      },
      previousFingerprint: computeDigestStateFingerprint({
        newFindingsCount: 0,
        dismissedFindingsCount: 0,
        resolvedFindingsCount: 0,
        blockedPrsCount: 0,
      }),
      consecutiveSkippedWeeks: 0,
      maxSilentWeeks: 4,
    });
    expect(hysteresis.shouldDispatch).toBe(false);
  });
});
