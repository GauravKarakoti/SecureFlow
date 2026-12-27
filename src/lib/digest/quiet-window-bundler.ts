import type { DigestSeverity, PrioritizeDigestResult } from "./digest-prioritizer";

export type DigestDeliveryDecision = "SEND_NOW" | "DEFER_TO_WINDOW" | "CRITICAL_BYPASS";

export interface QuietHoursConfig {
  startHourLocal: number; // e.g., 22
  endHourLocal: number;   // e.g., 7
  quietWeekdays?: readonly number[]; // 0=Sun..6=Sat
}

export interface DigestWindowEvaluation {
  decision: DigestDeliveryDecision;
  localHour: number;
  localWeekday: number;
  nextEligibleAtMs: number;
}

export function evaluateDigestDeliveryWindow(input: {
  nowUtcMs: number;
  tzOffsetMinutes: number;
  quietHours: QuietHoursConfig;
  hasCritical: boolean;
  bypassForCritical?: boolean;
}): DigestWindowEvaluation {
  const offsetMs = input.tzOffsetMinutes * 60_000;
  const localDate = new Date(input.nowUtcMs + offsetMs);
  const localHour = localDate.getUTCHours();
  const localWeekday = localDate.getUTCDay();

  const start = ((input.quietHours.startHourLocal % 24) + 24) % 24;
  const end = ((input.quietHours.endHourLocal % 24) + 24) % 24;
  const quietDays = new Set(input.quietHours.quietWeekdays ?? []);

  const inQuietHours =
    start === end
      ? false
      : start < end
        ? localHour >= start && localHour < end
        : localHour >= start || localHour < end;
  const inQuietDay = quietDays.has(localWeekday);

  if (!inQuietHours && !inQuietDay) {
    return {
      decision: "SEND_NOW",
      localHour,
      localWeekday,
      nextEligibleAtMs: input.nowUtcMs,
    };
  }

  if (input.hasCritical && (input.bypassForCritical ?? true)) {
    return {
      decision: "CRITICAL_BYPASS",
      localHour,
      localWeekday,
      nextEligibleAtMs: input.nowUtcMs,
    };
  }

  // Advance in 1-hour increments up to 7 days to find next active delivery hour
  let probeMs = input.nowUtcMs + 60 * 60_000;
  for (let h = 1; h <= 24 * 7; h++) {
    const probeLocal = new Date(probeMs + offsetMs);
    const pHour = probeLocal.getUTCHours();
    const pDay = probeLocal.getUTCDay();
    const pInQuietHours =
      start === end
        ? false
        : start < end
          ? pHour >= start && pHour < end
          : pHour >= start || pHour < end;
    if (!pInQuietHours && !quietDays.has(pDay)) {
      break;
    }
    probeMs += 60 * 60_000;
  }

  return {
    decision: "DEFER_TO_WINDOW",
    localHour,
    localWeekday,
    nextEligibleAtMs: probeMs,
  };
}

export interface WeightedDigestBundle {
  included: PrioritizeDigestResult["items"];
  overflowBySeverity: Record<DigestSeverity, number>;
  overflowCount: number;
}
