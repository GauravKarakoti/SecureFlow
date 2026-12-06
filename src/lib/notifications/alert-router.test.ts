import { describe, expect, it } from "vitest";
import {
  isWithinUtcQuietHours,
  routeSecurityAlerts,
  type AlertChannelRule,
  type SecurityAlertEvent,
} from "./alert-router";

describe("alert-router (#2481)", () => {
  it("handles wrap-around UTC quiet hours accurately", () => {
    const qh = { startHour: 22, endHour: 6 };
    expect(isWithinUtcQuietHours(23, qh)).toBe(true);
    expect(isWithinUtcQuietHours(4, qh)).toBe(true);
    expect(isWithinUtcQuietHours(12, qh)).toBe(false);
  });

  it("routes alerts by severity/repo, bypasses quiet hours for CRITICAL/SLA breaches, and deduplicates", () => {
    const channels: AlertChannelRule[] = [
      {
        id: "ch-slack",
        type: "SLACK",
        minSeverity: "HIGH",
        repositoryAllowlist: ["org/api"],
        quietHoursUtc: { startHour: 22, endHour: 6 },
      },
      {
        id: "ch-email",
        type: "EMAIL",
        minSeverity: "MEDIUM",
        digestMode: true,
      },
    ];

    const alerts: SecurityAlertEvent[] = [
      {
        id: "a1",
        repository: "org/api",
        severity: "HIGH",
        title: "SSRF",
        fingerprint: "fp-1",
        timestampUtc: "2026-12-06T02:00:00Z", // in quiet hours
      },
      {
        id: "a2",
        repository: "org/api",
        severity: "CRITICAL",
        title: "RCE",
        fingerprint: "fp-2",
        timestampUtc: "2026-12-06T02:00:00Z", // bypasses quiet hours
      },
      {
        id: "a2-dup",
        repository: "org/api",
        severity: "CRITICAL",
        title: "RCE duplicate",
        fingerprint: "fp-2",
        timestampUtc: "2026-12-06T02:00:00Z",
      },
    ];

    const plan = routeSecurityAlerts(alerts, channels);
    // a1 suppressed in slack due to QUIET_HOURS, routed to email as DIGEST
    expect(plan.suppressed).toContainEqual({
      alertId: "a1",
      channelId: "ch-slack",
      reason: "QUIET_HOURS",
    });
    // a2 bypasses quiet hours on slack and goes IMMEDIATE on both channels; a2-dup is deduped
    expect(plan.dispatches.filter((d) => d.alertId === "a2")).toEqual([
      expect.objectContaining({
        channelId: "ch-slack",
        deliveryMode: "IMMEDIATE",
        quietHoursBypassed: true,
      }),
      expect.objectContaining({
        channelId: "ch-email",
        deliveryMode: "IMMEDIATE",
        quietHoursBypassed: false,
      }),
    ]);
    expect(plan.dispatches.some((d) => d.alertId === "a2-dup")).toBe(false);
  });
});
