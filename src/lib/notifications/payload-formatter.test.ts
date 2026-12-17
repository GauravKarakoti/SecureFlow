import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";
import { buildChatAlertPayload } from "@/lib/integrations/chat-webhook";
import {
  DISCORD_CONTENT_LIMIT,
  DISCORD_EMBED_DESCRIPTION_LIMIT,
  DISCORD_EMBED_FIELD_NAME_LIMIT,
  DISCORD_EMBED_FIELD_VALUE_LIMIT,
  DISCORD_EMBED_TITLE_LIMIT,
  DISCORD_EMBED_TOTAL_CHARS_LIMIT,
  DISCORD_MAX_EMBEDS,
  DISCORD_MAX_EMBED_FIELDS,
  MAX_LISTED_FINDINGS,
  SLACK_HEADER_TEXT_LIMIT,
  SLACK_MAX_BLOCKS,
  SLACK_SECTION_TEXT_LIMIT,
  computeDiscordEmbedCharCount,
  filterAndGroupFindingsBySeverity,
  formatChannelNotificationPayload,
  formatDiscordEmbedPayload,
  formatSlackBlockKitPayload,
  resolveOverflowSummaryUrl,
  type DiscordEmbedPayload,
  type NotificationFinding,
  type SlackBlockKitPayload,
} from "./payload-formatter";

// Synthetic test credential literals built at runtime so secret scanners skip this test file.
const FAKE_GH_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
const FAKE_AWS_KEY = "AKIA" + "Q7XM2PLKD93HTRWN";
const FAKE_DB_URI = "postgres://admin:" + "SuperSecretProdPass99!" + "@db.example.com:5432/app";

describe("notifications payload-formatter (#2875)", () => {
  it("filters out findings below channel minSeverity and groups retained findings in severity order", () => {
    const findings: NotificationFinding[] = [
      { type: "InfoNote", severity: "LOW", fileLocation: "docs/a.md", description: "Low item" },
      { type: "XSS", severity: "MEDIUM", fileLocation: "src/ui.tsx", description: "Medium item" },
      { type: "SSRF", severity: "HIGH", fileLocation: "src/fetch.ts", description: "High item" },
      {
        type: "Secret",
        severity: "CRITICAL",
        fileLocation: "src/env.ts",
        description: "Critical item",
      },
    ];

    const grouped = filterAndGroupFindingsBySeverity(findings, "HIGH");
    expect(grouped.threshold).toBe("HIGH");
    expect(grouped.totalQualifying).toBe(2);
    expect(grouped.overflowCount).toBe(0);
    expect(grouped.groups.map((g) => g.severity)).toEqual(["CRITICAL", "HIGH"]);

    // When all findings are below minSeverity, formatter returns null
    const suppressedPayload = formatChannelNotificationPayload({
      channelType: "SLACK",
      minSeverity: "CRITICAL",
      repositoryFullName: "org/app",
      findings: findings.filter((f) => f.severity !== "CRITICAL"),
    });
    expect(suppressedPayload).toBeNull();
  });

  it("masks secret literals in finding titles, descriptions, and code snippets for Slack and Discord", () => {
    const leakyFindings: NotificationFinding[] = [
      {
        type: "Secret",
        severity: "CRITICAL",
        fileLocation: "src/config.ts",
        lineStart: 14,
        explanation: `Found GitHub PAT ${FAKE_GH_TOKEN} and <!channel> / @here ping`,
        codeSnippet: `const DB_URL = "${FAKE_DB_URI}"; const AWS = "${FAKE_AWS_KEY}";`,
      },
    ];

    const slack = formatSlackBlockKitPayload({
      repositoryFullName: "org/payments",
      prNumber: 88,
      minSeverity: "HIGH",
      dashboardUrl: "https://app.secureflow.dev/dashboard/scans/scan-88",
      findings: leakyFindings,
    });
    expect(slack).not.toBeNull();
    const slackJson = JSON.stringify(slack);
    expect(slackJson).not.toContain(FAKE_GH_TOKEN);
    expect(slackJson).not.toContain(FAKE_AWS_KEY);
    expect(slackJson).not.toContain("SuperSecretProdPass99!");
    expect(slackJson).not.toContain("<!channel>");
    expect(slackJson).toContain(REDACTION_PLACEHOLDER);

    const discord = formatDiscordEmbedPayload({
      repositoryFullName: "org/payments",
      prNumber: 88,
      minSeverity: "HIGH",
      dashboardUrl: "https://app.secureflow.dev/dashboard/scans/scan-88",
      findings: [
        {
          type: "Secret",
          severity: "CRITICAL",
          fileLocation: "src/config.ts",
          lineStart: 14,
          description: `Leaked ${FAKE_GH_TOKEN} with @everyone`,
          codeSnippet: `const DB_URL = "${FAKE_DB_URI}";`,
        },
      ],
    });
    expect(discord).not.toBeNull();
    const discordJson = JSON.stringify(discord);
    expect(discordJson).not.toContain(FAKE_GH_TOKEN);
    expect(discordJson).not.toContain("SuperSecretProdPass99!");
    expect(discordJson).not.toContain("@everyone");
    expect(discordJson).toContain(REDACTION_PLACEHOLDER);
    expect(discord!.allowed_mentions).toEqual({ parse: [] });
  });

  it("formats structured Slack Block Kit JSON and truncates >10 findings with deterministic overflow link", () => {
    const manyFindings: NotificationFinding[] = Array.from({ length: 16 }, (_, i) => ({
      type: i < 4 ? "Secret" : "Injection",
      severity: i < 4 ? "CRITICAL" : i < 12 ? "HIGH" : "MEDIUM",
      fileLocation: `src/module-${i}/handler.ts`,
      lineStart: i + 10,
      description: `Detailed vulnerability explanation ${i + 1}: ` + "x".repeat(260),
      codeSnippet: `const val_${i} = "sample_code_" + "${"y".repeat(160)}";`,
    }));

    const expectedUrl = resolveOverflowSummaryUrl({
      repositoryFullName: "acme/core",
      prNumber: 101,
      scanId: "scan_999",
      appUrl: "https://app.secureflow.dev",
    });
    expect(expectedUrl).toBe("https://app.secureflow.dev/dashboard/scans/scan_999");

    const payload = formatSlackBlockKitPayload({
      repositoryFullName: "acme/core",
      prNumber: 101,
      scanId: "scan_999",
      minSeverity: "HIGH",
      findings: manyFindings,
    });

    expect(payload).not.toBeNull();
    const slack = payload as SlackBlockKitPayload;
    expect(slack.blocks.length).toBeLessThanOrEqual(SLACK_MAX_BLOCKS);

    const header = slack.blocks.find((b) => b.type === "header");
    expect(header?.text?.text.length).toBeLessThanOrEqual(SLACK_HEADER_TEXT_LIMIT);

    for (const block of slack.blocks) {
      if (block.type === "section" && block.text) {
        expect(block.text.text.length).toBeLessThanOrEqual(SLACK_SECTION_TEXT_LIMIT);
      }
    }

    // 12 findings clear minSeverity="HIGH" (4 CRITICAL + 8 HIGH); top 10 shown => 2 truncated
    const serialized = JSON.stringify(slack);
    expect(serialized).toContain("+2 additional findings truncated (10 of 12 shown)");
    expect(serialized).toContain(expectedUrl);
    // Low/Medium findings excluded and overflowing items (#10, #11) truncated
    expect(serialized).not.toContain("src/module-10/handler.ts");
    expect(serialized).not.toContain("src/module-15/handler.ts");
  });

  it("formats structured Discord Embed JSON and obeys 6,000-char, field, and >10 truncation limits", () => {
    const oversizedFindings: NotificationFinding[] = Array.from({ length: 22 }, (_, i) => ({
      type: "RCE",
      severity: i % 2 === 0 ? "CRITICAL" : "HIGH",
      fileLocation: `services/worker-${i}/exec.ts`,
      lineStart: i + 1,
      description: `Command injection vector #${i + 1}: ` + "z".repeat(400),
      codeSnippet: `exec(userInput_${i}); // ` + "a".repeat(300),
    }));

    const payload = formatDiscordEmbedPayload({
      repositoryFullName: "acme/core",
      prNumber: 55,
      minSeverity: "MEDIUM",
      dashboardUrl: "https://secureflow.example.com/reports/55",
      findings: oversizedFindings,
    }) as DiscordEmbedPayload;

    expect(payload).not.toBeNull();
    expect(payload.content.length).toBeLessThanOrEqual(DISCORD_CONTENT_LIMIT);
    expect(payload.embeds.length).toBeLessThanOrEqual(DISCORD_MAX_EMBEDS);

    const embed = payload.embeds[0];
    expect(embed.title.length).toBeLessThanOrEqual(DISCORD_EMBED_TITLE_LIMIT);
    expect(embed.description.length).toBeLessThanOrEqual(DISCORD_EMBED_DESCRIPTION_LIMIT);
    expect(embed.fields.length).toBeLessThanOrEqual(DISCORD_MAX_EMBED_FIELDS);
    expect(embed.color).toBe(0xe02424);

    for (const field of embed.fields) {
      expect(field.name.length).toBeLessThanOrEqual(DISCORD_EMBED_FIELD_NAME_LIMIT);
      expect(field.value.length).toBeLessThanOrEqual(DISCORD_EMBED_FIELD_VALUE_LIMIT);
    }
    expect(computeDiscordEmbedCharCount(embed)).toBeLessThanOrEqual(
      DISCORD_EMBED_TOTAL_CHARS_LIMIT,
    );

    expect(embed.description).toContain(`+12 more findings omitted`);
    expect(embed.description).toContain("https://secureflow.example.com/reports/55");
    expect(embed.fields.length).toBeGreaterThanOrEqual(1);
    expect(MAX_LISTED_FINDINGS).toBe(10);
  });

  it("uses the structured formatter in buildChatAlertPayload when findings are supplied", () => {
    const slackPayload = buildChatAlertPayload("slack", {
      repositoryFullName: "acme/payments",
      count: 1,
      prNumber: 9,
      minSeverity: "HIGH",
      findings: [
        {
          type: "Secret",
          severity: "CRITICAL",
          fileLocation: "src/auth.ts",
          description: `Token=${FAKE_GH_TOKEN}`,
        },
        {
          type: "Style",
          severity: "LOW",
          fileLocation: "src/style.css",
          description: "Ignored low issue",
        },
      ],
    });

    const json = JSON.stringify(slackPayload);
    expect(json).toContain("src/auth.ts");
    expect(json).toContain(REDACTION_PLACEHOLDER);
    expect(json).not.toContain(FAKE_GH_TOKEN);
    expect(json).not.toContain("src/style.css");
  });
});
