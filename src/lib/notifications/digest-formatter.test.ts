import { describe, expect, it } from "vitest";
import { formatSeverityDigestForChannel, type DigestAlertEntry } from "./digest-formatter";
import {
  prepareDigestDispatches,
  type AlertChannelRule,
  type SecurityAlertEvent,
} from "./alert-router";

const FAKE_GH_TOKEN = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz1234";

function makeEntry(
  idx: number,
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO",
  snippet?: string,
): DigestAlertEntry {
  return {
    repositoryFullName: `acme/service-${idx % 2}`,
    finding: {
      id: `f-${idx}`,
      type: "SAST",
      severity,
      fileLocation: `src/handler-${idx}.ts`,
      lineStart: 10 + idx,
      title: `Finding ${idx}`,
      codeSnippet: snippet ?? null,
    },
  };
}

describe("digest-formatter", () => {
  it("filters below minSeverity, masks secret snippets, and formats Slack Block Kit with overflow >10", () => {
    const entries: DigestAlertEntry[] = [
      makeEntry(0, "LOW", "const note = 'ignore me';"),
      ...Array.from({ length: 12 }, (_, i) =>
        makeEntry(
          i + 1,
          i === 0 ? "CRITICAL" : "HIGH",
          i === 0 ? `const token = '${FAKE_GH_TOKEN}';` : undefined,
        ),
      ),
    ];

    const result = formatSeverityDigestForChannel(entries, {
      channelId: "chan-slack",
      channelType: "SLACK",
      minSeverity: "HIGH",
      appUrl: "https://secureflow.example.com",
    });

    expect(result).not.toBeNull();
    expect(result!.totalMatched).toBe(12);
    expect(result!.listedCount).toBe(10);
    expect(result!.overflowCount).toBe(2);
    expect(result!.countsBySeverity).toEqual({
      CRITICAL: 1,
      HIGH: 11,
      MEDIUM: 0,
      LOW: 0,
      INFO: 0,
    });

    const serialized = JSON.stringify(result!.payload);
    expect(serialized).not.toContain(FAKE_GH_TOKEN);
    expect(serialized).toContain("+2 more finding(s) omitted");
    expect(serialized).toContain("View full digest");
  });

  it("formats Discord Embeds within Discord field limits and respects minSeverity", () => {
    const entries = [makeEntry(1, "CRITICAL"), makeEntry(2, "MEDIUM")];
    const result = formatSeverityDigestForChannel(entries, {
      channelId: "chan-discord",
      channelType: "DISCORD",
      minSeverity: "HIGH",
    });

    expect(result).not.toBeNull();
    expect(result!.totalMatched).toBe(1);
    const payload = result!.payload as { embeds: Array<{ fields: Array<{ name: string }> }> };
    expect(payload.embeds).toHaveLength(1);
    expect(payload.embeds[0].fields).toHaveLength(1);
    expect(payload.embeds[0].fields[0].name).toContain("[CRITICAL]");
  });

  it("wires cross-repo digest formatting into prepareDigestDispatches in alert-router", () => {
    const channels: AlertChannelRule[] = [
      {
        id: "slack-digest",
        type: "SLACK",
        enabled: true,
        minSeverity: "HIGH",
        digestMode: true,
      },
    ];
    const alerts: SecurityAlertEvent[] = [
      {
        id: "a1",
        repository: "acme/api",
        severity: "HIGH",
        title: "SSRF in proxy",
        type: "SAST",
        fileLocation: "src/proxy.ts",
      },
      {
        id: "a2",
        repository: "acme/web",
        severity: "HIGH",
        title: "Open redirect",
        type: "SAST",
        fileLocation: "src/redirect.ts",
      },
    ];

    const digests = prepareDigestDispatches(alerts, channels, {
      nowUtc: new Date("2026-12-17T12:00:00Z"),
    });
    expect(digests).toHaveLength(1);
    expect(digests[0].totalMatched).toBe(2);
    expect(digests[0].channelId).toBe("slack-digest");
  });

  it("counts INFO severity entries and formats TELEGRAM digest channels", () => {
    const telegramDigest = formatSeverityDigestForChannel(
      [makeEntry(1, "INFO"), makeEntry(2, "HIGH")],
      {
        channelId: "chan-tg",
        channelType: "TELEGRAM",
        minSeverity: "INFO",
      },
    );

    expect(telegramDigest).not.toBeNull();
    expect(telegramDigest!.countsBySeverity).toEqual({
      CRITICAL: 0,
      HIGH: 1,
      MEDIUM: 0,
      LOW: 0,
      INFO: 1,
    });
  });
});
