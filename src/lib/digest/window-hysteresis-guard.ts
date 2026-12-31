import crypto from "node:crypto";

export interface ZonedDateParts {
  year: number;
  month: number;
  day: number;
  weekday: number; // 0 = Sunday .. 6 = Saturday
  hour: number;
  minute: number;
  second: number;
}

export interface TimezoneDigestWindow {
  timeZone: string;
  fellBackToUtc: boolean;
  startDate: Date;
  endDate: Date;
  durationHours: number;
}

export interface DigestHysteresisStateInput {
  newFindingsCount: number;
  dismissedFindingsCount: number;
  resolvedFindingsCount: number;
  blockedPrsCount: number;
  countsBySeverity?: Record<string, number>;
  slaBreachedCount?: number;
  topItems?: ReadonlyArray<{
    dedupeKey: string;
    severity: string;
    slaBreached?: boolean;
  }>;
}

export type DigestHysteresisStatus =
  | "ACTIVE_DELTA"
  | "SLA_OVERRIDE"
  | "HEARTBEAT_REMINDER"
  | "SUPPRESSED_QUIET_WEEK";

export interface DigestHysteresisDecision {
  shouldDispatch: boolean;
  status: DigestHysteresisStatus;
  nextConsecutiveSkippedWeeks: number;
  reason: string;
}

const WEEKDAY_NAME_TO_NUM: Record<string, number> = {
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6,
};

/**
 * Validates an IANA time zone identifier, falling back cleanly to `"UTC"` if
 * invalid or omitted.
 */
export function resolveValidIanaTimeZone(rawTimeZone?: string | null): {
  timeZone: string;
  fellBackToUtc: boolean;
} {
  const candidate = rawTimeZone?.trim();
  if (!candidate) return { timeZone: "UTC", fellBackToUtc: false };
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: candidate });
    return { timeZone: candidate, fellBackToUtc: false };
  } catch {
    return { timeZone: "UTC", fellBackToUtc: true };
  }
}

/**
 * Extracts Gregorian calendar fields and weekday (0=Sun..6=Sat) in `timeZone`.
 */
export function getZonedCalendarParts(date: Date, timeZone: string): ZonedDateParts {
  const formatter = new Intl.DateTimeFormat("en-US", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    weekday: "short",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });

  const parts = formatter.formatToParts(date);
  const byType = new Map<string, string>();
  for (const p of parts) {
    byType.set(p.type, p.value);
  }

  const rawHour = Number(byType.get("hour") ?? "0");
  return {
    year: Number(byType.get("year") ?? "1970"),
    month: Number(byType.get("month") ?? "1"),
    day: Number(byType.get("day") ?? "1"),
    weekday: WEEKDAY_NAME_TO_NUM[byType.get("weekday") ?? "Mon"] ?? 1,
    hour: rawHour === 24 ? 0 : rawHour,
    minute: Number(byType.get("minute") ?? "0"),
    second: Number(byType.get("second") ?? "0"),
  };
}

/**
 * Resolves a local wall-clock instant `(year, month, day, hour, minute, second)` in
 * `timeZone` back into the exact UTC `Date`, converging safely across DST shifts.
 */
function zonedWallClockToUtcDate(
  wall: { year: number; month: number; day: number; hour: number; minute?: number; second?: number },
  timeZone: string,
): Date {
  const targetAsUtcMs = Date.UTC(
    wall.year,
    wall.month - 1,
    wall.day,
    wall.hour,
    wall.minute ?? 0,
    wall.second ?? 0,
  );
  let guessMs = targetAsUtcMs;

  for (let i = 0; i < 3; i++) {
    const p = getZonedCalendarParts(new Date(guessMs), timeZone);
    const localInZoneAsUtcMs = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
    const deltaMs = targetAsUtcMs - localInZoneAsUtcMs;
    if (deltaMs === 0) break;
    guessMs += deltaMs;
  }

  return new Date(guessMs);
}

/**
 * Shifts a calendar date by `deltaDays` purely in Gregorian calendar space so DST
 * transitions keep the requested local hour aligned (yielding 167h/168h/169h weeks).
 */
function addCalendarDays(year: number, month: number, day: number, deltaDays: number): {
  year: number;
  month: number;
  day: number;
} {
  const d = new Date(Date.UTC(year, month - 1, day + deltaDays, 12, 0, 0));
  return {
    year: d.getUTCFullYear(),
    month: d.getUTCMonth() + 1,
    day: d.getUTCDate(),
  };
}

/**
 * Computes the DST-aligned weekly digest delivery window ending at the most recent
 * scheduled `anchorWeekday` + `anchorHourLocal` in the user's IANA time zone.
 */
export function computeTimezoneDigestWindow(
  options: {
    now?: Date;
    timeZone?: string | null;
    anchorWeekday?: number; // 0 = Sunday .. 6 = Saturday, default 1 (Monday)
    anchorHourLocal?: number; // 0..23, default 8
  } = {},
): TimezoneDigestWindow {
  const now = options.now ?? new Date();
  const { timeZone, fellBackToUtc } = resolveValidIanaTimeZone(options.timeZone);
  const anchorWeekday = ((Math.floor(options.anchorWeekday ?? 1) % 7) + 7) % 7;
  const anchorHourLocal = Math.max(0, Math.min(23, Math.floor(options.anchorHourLocal ?? 8)));

  const localNow = getZonedCalendarParts(now, timeZone);
  let daysBack = (localNow.weekday - anchorWeekday + 7) % 7;
  if (daysBack === 0 && localNow.hour < anchorHourLocal) {
    daysBack = 7;
  }

  const endCal = addCalendarDays(localNow.year, localNow.month, localNow.day, -daysBack);
  const startCal = addCalendarDays(endCal.year, endCal.month, endCal.day, -7);

  const endDate = zonedWallClockToUtcDate({ ...endCal, hour: anchorHourLocal }, timeZone);
  const startDate = zonedWallClockToUtcDate({ ...startCal, hour: anchorHourLocal }, timeZone);
  const durationHours = Number(((endDate.getTime() - startDate.getTime()) / 3_600_000).toFixed(2));

  return {
    timeZone,
    fellBackToUtc,
    startDate,
    endDate,
    durationHours,
  };
}

/**
 * Computes a deterministic SHA-256 fingerprint over weekly digest counts,
 * severity distributions, SLA breaches, and top prioritized findings.
 */
export function computeDigestStateFingerprint(input: DigestHysteresisStateInput): string {
  const canonical = {
    new: Math.max(0, Math.floor(input.newFindingsCount)),
    dismissed: Math.max(0, Math.floor(input.dismissedFindingsCount)),
    resolved: Math.max(0, Math.floor(input.resolvedFindingsCount)),
    blocked: Math.max(0, Math.floor(input.blockedPrsCount)),
    slaBreachedCount: Math.max(0, Math.floor(input.slaBreachedCount ?? 0)),
    countsBySeverity: input.countsBySeverity
      ? Object.keys(input.countsBySeverity)
          .sort()
          .reduce<Record<string, number>>((acc, k) => {
            acc[k] = input.countsBySeverity![k] ?? 0;
            return acc;
          }, {})
      : {},
    topItems: (input.topItems ?? []).map((item) => ({
      dedupeKey: item.dedupeKey,
      severity: item.severity,
      slaBreached: Boolean(item.slaBreached),
    })),
  };

  return crypto.createHash("sha256").update(JSON.stringify(canonical), "utf8").digest("hex");
}

/**
 * Determines whether a scheduled digest should be suppressed during consecutive
 * zero-activity weeks or dispatched due to state changes, SLA breaches, or
 * reaching the maximum silent-week heartbeat threshold.
 */
export function evaluateZeroDeltaDigestHysteresis(input: {
  state: DigestHysteresisStateInput;
  previousFingerprint?: string | null;
  consecutiveSkippedWeeks?: number;
  maxSilentWeeks?: number;
}): DigestHysteresisDecision & { fingerprint: string } {
  const fingerprint = computeDigestStateFingerprint(input.state);
  const skipped = Math.max(0, Math.floor(input.consecutiveSkippedWeeks ?? 0));
  const maxSilentWeeks = Math.max(1, Math.floor(input.maxSilentWeeks ?? 4));
  const hasActivity =
    input.state.newFindingsCount > 0 ||
    input.state.dismissedFindingsCount > 0 ||
    input.state.resolvedFindingsCount > 0 ||
    input.state.blockedPrsCount > 0;

  if ((input.state.slaBreachedCount ?? 0) > 0 && fingerprint !== input.previousFingerprint) {
    return {
      shouldDispatch: true,
      status: "SLA_OVERRIDE",
      nextConsecutiveSkippedWeeks: 0,
      reason: "Active SLA breaches or priority changes bypass zero-delta suppression.",
      fingerprint,
    };
  }

  if (hasActivity || !input.previousFingerprint || fingerprint !== input.previousFingerprint) {
    return {
      shouldDispatch: true,
      status: "ACTIVE_DELTA",
      nextConsecutiveSkippedWeeks: 0,
      reason: "Weekly activity or prioritized backlog changed since the last digest.",
      fingerprint,
    };
  }

  if (skipped + 1 >= maxSilentWeeks) {
    return {
      shouldDispatch: true,
      status: "HEARTBEAT_REMINDER",
      nextConsecutiveSkippedWeeks: 0,
      reason: `Reached max silent threshold (${maxSilentWeeks} weeks); emitting periodic heartbeat digest.`,
      fingerprint,
    };
  }

  return {
    shouldDispatch: false,
    status: "SUPPRESSED_QUIET_WEEK",
    nextConsecutiveSkippedWeeks: skipped + 1,
    reason: `Zero delta across quiet week (${skipped + 1}/${maxSilentWeeks} skipped).`,
    fingerprint,
  };
}
