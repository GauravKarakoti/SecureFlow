import { describe, it, expect, vi, beforeEach } from "vitest";

const mocks = vi.hoisted(() => ({
  findManyChannels: vi.fn(),
  updateChannel: vi.fn(),
  createAuditLog: vi.fn(),
  dispatchOutboundWebhook: vi.fn(),
}));

vi.mock("@/lib/queue/redis", () => ({
  redis: null,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    chatAlertChannel: {
      findMany: mocks.findManyChannels,
      update: mocks.updateChannel,
    },
    auditLog: {
      create: mocks.createAuditLog,
    },
  },
}));

vi.mock("@/lib/queue/outbound-dispatch", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/queue/outbound-dispatch")>();
  return {
    ...actual,
    dispatchOutboundWebhook: mocks.dispatchOutboundWebhook,
  };
});

import {
  assertChatAlertChannelUrl,
  maskChatChannelUrl,
  encryptChatChannelUrl,
  decryptChatChannelUrl,
  buildScanChatAlertPayload,
  dispatchScanChatAlerts,
  clearInMemoryChatChannelDedupe,
} from "./chat-alert-channels";

const SLACK_URL = "https://hooks.slack.com/services/T111/B222/SECRETTOKEN";
const DISCORD_URL = "https://discord.com/api/webhooks/123456789/discord_secret_token";
const TEAMS_URL = "https://outlook.office.com/webhook/tenant-guid/IncomingWebhook/teams-secret";
const TEAMS_FLOW_URL =
  "https://defaulttenant.01.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke";

describe("chat-alert-channels URL validation, masking & encryption (#2357)", () => {
  it("validates official Slack, Discord, and Microsoft Teams URLs via host allowlist", () => {
    expect(assertChatAlertChannelUrl(SLACK_URL)).toMatchObject({ provider: "slack" });
    expect(assertChatAlertChannelUrl(DISCORD_URL)).toMatchObject({ provider: "discord" });
    expect(assertChatAlertChannelUrl(TEAMS_URL)).toMatchObject({ provider: "teams" });
    expect(assertChatAlertChannelUrl(TEAMS_FLOW_URL)).toMatchObject({ provider: "teams" });
  });

  it("rejects SSRF targets, non-https, embedded credentials, custom ports, and mismatched providers", () => {
    expect(() => assertChatAlertChannelUrl("http://hooks.slack.com/services/T1/B2/X")).toThrow(
      /only https/,
    );
    expect(() => assertChatAlertChannelUrl("https://127.0.0.1/services/T1/B2/X")).toThrow(
      /Invalid webhook host/,
    );
    expect(() => assertChatAlertChannelUrl("https://169.254.169.254/latest/meta-data")).toThrow(
      /Invalid webhook host/,
    );
    expect(() => assertChatAlertChannelUrl("https://evil.example.com/webhook")).toThrow(
      /Invalid webhook host/,
    );
    expect(() =>
      assertChatAlertChannelUrl("https://user:pass@hooks.slack.com/services/T1/B2/X"),
    ).toThrow(/credentials/);
    expect(() =>
      assertChatAlertChannelUrl("https://hooks.slack.com:8443/services/T1/B2/X"),
    ).toThrow(/custom port/);
    expect(() => assertChatAlertChannelUrl(SLACK_URL, "discord")).toThrow(
      /belongs to provider "slack", expected "discord"/,
    );
  });

  it("masks tokens and round-trips AES-256-GCM encryption at rest", () => {
    const maskedSlack = maskChatChannelUrl(SLACK_URL);
    const maskedDiscord = maskChatChannelUrl(DISCORD_URL);
    const maskedTeams = maskChatChannelUrl(TEAMS_URL);

    expect(maskedSlack).not.toContain("SECRETTOKEN");
    expect(maskedSlack).toBe("https://hooks.slack.com/services/••••••••");
    expect(maskedDiscord).not.toContain("discord_secret_token");
    expect(maskedDiscord).toBe("https://discord.com/api/webhooks/123456789/••••••••");
    expect(maskedTeams).not.toContain("teams-secret");
    expect(maskedTeams).toBe("https://outlook.office.com/webhook/••••••••");

    const encrypted = encryptChatChannelUrl(TEAMS_URL);
    expect(encrypted).toMatch(/^enc:v1:aes-256-gcm:/);
    expect(encrypted).not.toContain("teams-secret");
    expect(decryptChatChannelUrl(encrypted)).toBe(TEAMS_URL);
  });
});

describe("chat-alert-channels per-provider payload formatting (#2357)", () => {
  const findings = [
    {
      severity: "MEDIUM",
      type: "Missing Security Header",
      fileLocation: "src/server.ts",
      lineStart: 14,
      codeSnippet: "app.use(cors())",
    },
    {
      severity: "CRITICAL",
      type: "SQL Injection",
      fileLocation: "src/db/users.ts",
      lineStart: 42,
      codeSnippet: "db.query('SELECT * FROM users WHERE id=' + id)",
    },
    {
      severity: "HIGH",
      type: "SSRF",
      fileLocation: "src/fetch.ts",
      lineStart: 8,
    },
  ];

  it("formats compact Slack Block Kit payload with repo, PR link, severity counts, and top finding", () => {
    const payload = buildScanChatAlertPayload("slack", {
      repositoryFullName: "acme/api",
      prNumber: 77,
      findings,
      webUrl: "https://github.com",
      dashboardUrl: "https://app.secureflow.dev/dashboard",
    });

    const serialized = JSON.stringify(payload);
    expect(serialized).toContain("acme/api");
    expect(serialized).toContain("https://github.com/acme/api/pull/77");
    expect(serialized).toContain("CRITICAL: 1, HIGH: 1, MEDIUM: 1");
    expect(serialized).toContain("[CRITICAL] SQL Injection (src/db/users.ts:42)");
    // Never leaks raw code snippets
    expect(serialized).not.toContain("SELECT * FROM users");
  });

  it("formats compact Discord embed payload with repo, PR link, severity counts, and top finding", () => {
    const payload = buildScanChatAlertPayload("discord", {
      repositoryFullName: "acme/api",
      prNumber: 77,
      findings,
      webUrl: "https://github.com",
    });

    const serialized = JSON.stringify(payload);
    expect(serialized).toContain("acme/api");
    expect(serialized).toContain("https://github.com/acme/api/pull/77");
    expect(serialized).toContain("CRITICAL: 1, HIGH: 1, MEDIUM: 1");
    expect(serialized).toContain("[CRITICAL] SQL Injection (src/db/users.ts:42)");
    expect(serialized).not.toContain("SELECT * FROM users");
  });

  it("formats compact Microsoft Teams MessageCard payload with repo, PR link, severity counts, and top finding", () => {
    const payload = buildScanChatAlertPayload("teams", {
      repositoryFullName: "acme/api",
      prNumber: 77,
      findings,
      webUrl: "https://github.com",
    });

    expect(payload["@type"]).toBe("MessageCard");
    const serialized = JSON.stringify(payload);
    expect(serialized).toContain("acme/api");
    expect(serialized).toContain("https://github.com/acme/api/pull/77");
    expect(serialized).toContain("CRITICAL: 1, HIGH: 1, MEDIUM: 1");
    expect(serialized).toContain("[CRITICAL] SQL Injection (src/db/users.ts:42)");
    expect(serialized).not.toContain("SELECT * FROM users");
  });
});

describe("dispatchScanChatAlerts (#2357)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearInMemoryChatChannelDedupe();
    mocks.updateChannel.mockResolvedValue({});
    mocks.createAuditLog.mockResolvedValue({});
  });

  it("sends one message per configured channel when CRITICAL finding is present, respecting minSeverity", async () => {
    mocks.findManyChannels.mockResolvedValueOnce([
      {
        id: "ch-slack",
        userId: "user-1",
        name: "SecOps Slack",
        provider: "slack",
        encryptedUrl: encryptChatChannelUrl(SLACK_URL),
        maskedUrl: maskChatChannelUrl(SLACK_URL),
        minSeverity: "CRITICAL",
        enabled: true,
      },
      {
        id: "ch-discord",
        userId: "user-1",
        name: "Platform Discord",
        provider: "discord",
        encryptedUrl: encryptChatChannelUrl(DISCORD_URL),
        maskedUrl: maskChatChannelUrl(DISCORD_URL),
        minSeverity: "HIGH",
        enabled: true,
      },
      {
        id: "ch-teams",
        userId: "user-1",
        name: "Engineering Teams",
        provider: "teams",
        encryptedUrl: encryptChatChannelUrl(TEAMS_URL),
        maskedUrl: maskChatChannelUrl(TEAMS_URL),
        minSeverity: "CRITICAL",
        enabled: true,
      },
    ]);

    mocks.dispatchOutboundWebhook.mockResolvedValue({ status: 200, ok: true });

    const res = await dispatchScanChatAlerts({
      scanJobId: "job-crit-1",
      userId: "user-1",
      repositoryFullName: "acme/payments",
      prNumber: 9,
      findings: [{ severity: "CRITICAL", type: "Hardcoded AWS Key", fileLocation: "config.ts" }],
    });

    expect(res.attempted).toBe(3);
    expect(res.sent).toBe(3);
    expect(res.failed).toBe(0);
    expect(mocks.dispatchOutboundWebhook).toHaveBeenCalledTimes(3);
  });

  it("skips channels below threshold and sends nothing on clean scans", async () => {
    const cleanRes = await dispatchScanChatAlerts({
      scanJobId: "job-clean",
      userId: "user-1",
      repositoryFullName: "acme/payments",
      prNumber: 10,
      findings: [],
    });
    expect(cleanRes).toEqual({ attempted: 0, sent: 0, failed: 0, results: [] });
    expect(mocks.findManyChannels).not.toHaveBeenCalled();

    mocks.findManyChannels.mockResolvedValueOnce([
      {
        id: "ch-crit-only",
        userId: "user-1",
        name: "Critical Only",
        provider: "slack",
        encryptedUrl: encryptChatChannelUrl(SLACK_URL),
        maskedUrl: maskChatChannelUrl(SLACK_URL),
        minSeverity: "CRITICAL",
        enabled: true,
      },
    ]);

    const lowOnlyRes = await dispatchScanChatAlerts({
      scanJobId: "job-low",
      userId: "user-1",
      repositoryFullName: "acme/payments",
      prNumber: 11,
      findings: [{ severity: "LOW", type: "Code Style", fileLocation: "a.ts" }],
    });
    expect(lowOnlyRes.attempted).toBe(0);
    expect(mocks.dispatchOutboundWebhook).not.toHaveBeenCalled();
  });

  it("never fails the scan when a channel fails, still delivers to healthy channels, and logs failures to AuditLog", async () => {
    mocks.findManyChannels.mockResolvedValueOnce([
      {
        id: "ch-fail",
        userId: "user-1",
        name: "Broken Slack",
        provider: "slack",
        encryptedUrl: encryptChatChannelUrl(SLACK_URL),
        maskedUrl: maskChatChannelUrl(SLACK_URL),
        minSeverity: "HIGH",
        enabled: true,
      },
      {
        id: "ch-ok",
        userId: "user-1",
        name: "Healthy Teams",
        provider: "teams",
        encryptedUrl: encryptChatChannelUrl(TEAMS_URL),
        maskedUrl: maskChatChannelUrl(TEAMS_URL),
        minSeverity: "HIGH",
        enabled: true,
      },
    ]);

    mocks.dispatchOutboundWebhook
      .mockResolvedValueOnce({ status: 400 }) // ch-fail (non-retryable 400)
      .mockResolvedValueOnce({ status: 200 }); // ch-ok

    const res = await dispatchScanChatAlerts({
      scanJobId: "job-partial-fail",
      userId: "user-1",
      repositoryFullName: "acme/payments",
      prNumber: 12,
      findings: [{ severity: "CRITICAL", type: "Auth Bypass", fileLocation: "auth.ts" }],
      initialBackoffMs: 1,
      maxRetries: 1,
    });

    expect(res.attempted).toBe(2);
    expect(res.sent).toBe(1);
    expect(res.failed).toBe(1);

    expect(mocks.createAuditLog).toHaveBeenCalledTimes(2);
    const failedAuditCall = mocks.createAuditLog.mock.calls.find(
      (c: any[]) => c[0]?.data?.action === "CHAT_ALERT_DISPATCH_FAILED",
    );
    expect(failedAuditCall).toBeDefined();
    expect(failedAuditCall![0].data.decision).toBe("FAILURE");
    expect(failedAuditCall![0].data.metadata.channelId).toBe("ch-fail");
    // Raw secret token must never appear in audit logs
    expect(JSON.stringify(failedAuditCall![0].data)).not.toContain("SECRETTOKEN");
  });
});
