import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";
import {
  isWithinUtcQuietHours,
  prepareAlertDispatches,
  routeSecurityAlerts,
  type AlertChannelRule,
  type SecurityAlertEvent,
} from "./alert-router";
import type { DiscordEmbedPayload, SlackBlockKitPayload } from "./payload-formatter";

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

  it("prepares severity-filtered, secret-masked Slack and Discord payloads per channel with overflow truncation (#2875)", () => {
    const fakeSecret = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyzABCD";
    const channels: AlertChannelRule[] = [
      { id: "ch-slack", type: "SLACK", minSeverity: "HIGH" },
      { id: "ch-discord", type: "DISCORD", minSeverity: "CRITICAL" },
    ];

    const alerts: SecurityAlertEvent[] = [
      ...Array.from({ length: 12 }, (_, idx) => ({
        id: `crit-${idx}`,
        repository: "org/backend",
        severity: "CRITICAL",
        type: "Secret",
        title: `Leaked key ${fakeSecret} (#${idx})`,
        fileLocation: `src/secrets-${idx}.ts`,
        codeSnippet: `const key = "${fakeSecret}";`,
        prNumber: 77,
        scanId: "scan-77",
      })),
      {
        id: "high-1",
        repository: "org/backend",
        severity: "HIGH",
        type: "SSRF",
        title: "Unvalidated URL fetch",
        fileLocation: "src/proxy.ts",
        prNumber: 77,
        scanId: "scan-77",
      },
      {
        id: "low-1",
        repository: "org/backend",
        severity: "LOW",
        type: "Info",
        title: "Minor comment",
        fileLocation: "src/readme.md",
      },
    ];

    const plan = prepareAlertDispatches(alerts, channels, {
      dashboardUrl: "https://app.secureflow.dev/dashboard/scans/scan-77",
    });

    const slackPrepared = plan.prepared.find((p) => p.channelId === "ch-slack");
    const discordPrepared = plan.prepared.find((p) => p.channelId === "ch-discord");
    expect(slackPrepared).toBeDefined();
    expect(discordPrepared).toBeDefined();

    // Slack (minSeverity HIGH) receives 13 alerts, renders 10, truncates 3
    const slackPayload = slackPrepared!.payload as SlackBlockKitPayload;
    const slackSerialized = JSON.stringify(slackPayload);
    expect(slackSerialized).not.toContain(fakeSecret);
    expect(slackSerialized).not.toContain("src/readme.md");
    expect(slackSerialized).toContain(REDACTION_PLACEHOLDER);
    expect(slackSerialized).toContain("+3 additional findings truncated (10 of 13 shown)");
    expect(slackSerialized).toContain("https://app.secureflow.dev/dashboard/scans/scan-77");

    // Discord (minSeverity CRITICAL) excludes HIGH + LOW, receives 12 CRITICAL alerts, truncates 2
    const discordPayload = discordPrepared!.payload as DiscordEmbedPayload;
    const discordSerialized = JSON.stringify(discordPayload);
    expect(discordSerialized).not.toContain(fakeSecret);
    expect(discordSerialized).not.toContain("src/proxy.ts");
    expect(discordSerialized).not.toContain("src/readme.md");
    expect(discordPayload.embeds[0].description).toContain("+2 more findings omitted");
  });
});
