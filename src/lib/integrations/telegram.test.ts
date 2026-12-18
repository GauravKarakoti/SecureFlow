import { describe, it, expect, vi, beforeEach } from "vitest";

const mocks = vi.hoisted(() => ({
  dispatchOutboundWebhook: vi.fn(),
  delayMs: vi.fn(async () => {}),
}));

vi.mock("@/lib/queue/redis", () => ({
  redis: null,
}));

vi.mock("@/lib/prisma", () => ({
  default: {},
}));

vi.mock("./chat-webhook", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./chat-webhook")>();
  return {
    ...actual,
    delayMs: mocks.delayMs,
  };
});

vi.mock("@/lib/queue/outbound-dispatch", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/queue/outbound-dispatch")>();
  return {
    ...actual,
    dispatchOutboundWebhook: mocks.dispatchOutboundWebhook,
  };
});

import { OutboundDeliveryError } from "@/lib/queue/outbound-dispatch";
import {
  buildTelegramEndpointUrl,
  buildTelegramAlertPayload,
  maskTelegramDestination,
  maskTelegramSecrets,
  validateTelegramBotToken,
  validateTelegramChatId,
} from "./telegram";
import {
  decryptChatChannelUrl,
  deliverChatAlertToUrl,
  encryptChatChannelUrl,
  maskChatChannelUrl,
} from "./chat-alert-channels";

const SAMPLE_BOT_TOKEN = "123456789:AAH_FakeTelegramBotToken_1234567890abc";
const SAMPLE_CHAT_ID = "-1001234567890";

describe("Telegram alert destination (#2842)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("validates bot tokens and chat IDs and encrypts + masks them cleanly", () => {
    expect(validateTelegramBotToken(` ${SAMPLE_BOT_TOKEN} `)).toBe(SAMPLE_BOT_TOKEN);
    expect(validateTelegramChatId(SAMPLE_CHAT_ID)).toBe(SAMPLE_CHAT_ID);
    expect(validateTelegramChatId("@team_alerts")).toBe("@team_alerts");

    expect(() => validateTelegramBotToken("bad-token")).toThrow(/Invalid Telegram bot token/);
    expect(() => validateTelegramChatId("not valid!")).toThrow(/Invalid Telegram chat ID/);

    const encodedUrl = buildTelegramEndpointUrl(SAMPLE_BOT_TOKEN, SAMPLE_CHAT_ID);
    const encrypted = encryptChatChannelUrl(encodedUrl);
    expect(encrypted).toMatch(/^enc:v1:aes-256-gcm:/);
    expect(encrypted).not.toContain(SAMPLE_BOT_TOKEN);
    expect(encrypted).not.toContain(SAMPLE_CHAT_ID);
    expect(decryptChatChannelUrl(encrypted)).toBe(encodedUrl);

    const masked = maskChatChannelUrl(encodedUrl);
    expect(masked).not.toContain("AAH_FakeTelegramBotToken");
    expect(masked).not.toContain("123456789");
    expect(masked).toContain("-100••••7890");
    expect(maskTelegramDestination(SAMPLE_BOT_TOKEN, "@team_alerts")).toContain("@te••••ts");
    expect(
      maskTelegramSecrets(
        `Failed POST https://api.telegram.org/bot${SAMPLE_BOT_TOKEN}/sendMessage`,
      ),
    ).toBe("Failed POST https://api.telegram.org/bot[REDACTED]/sendMessage");
  });

  it("builds a concise message with severity, repository, PR link, and rule name without secrets or code snippets", () => {
    const fakeAwsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
    const payload = buildTelegramAlertPayload({
      chatId: SAMPLE_CHAT_ID,
      repositoryFullName: "student-org/campus-app",
      prNumber: 42,
      webUrl: "https://github.com",
      findings: [
        {
          severity: "CRITICAL",
          type: `Hardcoded Credential \`const k = "${fakeAwsKey}"\``,
          fileLocation: "src/config.ts",
          lineStart: 10,
        },
      ],
    });

    expect(payload.chat_id).toBe(SAMPLE_CHAT_ID);
    expect(payload.parse_mode).toBe("HTML");
    const text = String(payload.text);
    expect(text).toContain("CRITICAL");
    expect(text).toContain("student-org/campus-app");
    expect(text).toContain("https://github.com/student-org/campus-app/pull/42");
    expect(text).toContain("Rule:");
    expect(text).not.toContain(fakeAwsKey);
    expect(text).not.toContain("const k =");
  });

  it("respects HTTP 429 rate limits with retry and backoff", async () => {
    const targetUrl = buildTelegramEndpointUrl(SAMPLE_BOT_TOKEN, SAMPLE_CHAT_ID);

    mocks.dispatchOutboundWebhook
      .mockRejectedValueOnce(
        new OutboundDeliveryError("Webhook failed with HTTP 429.", true, 429, {
          retryAfterSeconds: 1,
          bodyPreview: JSON.stringify({
            ok: false,
            error_code: 429,
            description: "Too Many Requests: retry after 1",
            parameters: { retry_after: 1 },
          }),
        }),
      )
      .mockResolvedValueOnce({
        status: 200,
        destination: "api.telegram.org",
        bodyPreview: '{"ok":true}',
      });

    const res = await deliverChatAlertToUrl(
      targetUrl,
      {
        repositoryFullName: "student-org/campus-app",
        prNumber: 12,
        findings: [{ severity: "HIGH", type: "SQL Injection" }],
        isTest: true,
      },
      {
        expectedProvider: "telegram",
        maxRetries: 2,
        initialBackoffMs: 5,
        maxRetryDelayMs: 25,
      },
    );

    expect(res.success).toBe(true);
    expect(res.attempts).toBe(2);
    expect(mocks.dispatchOutboundWebhook).toHaveBeenCalledTimes(2);
    expect(mocks.delayMs).toHaveBeenCalledWith(25);
    const sentUrl = mocks.dispatchOutboundWebhook.mock.calls[0]![0].url;
    expect(sentUrl).toBe(`https://api.telegram.org/bot${SAMPLE_BOT_TOKEN}/sendMessage`);
  });

  it("does not retry invalid credentials (401/403) and returns a clear error without leaking tokens", async () => {
    const targetUrl = buildTelegramEndpointUrl(SAMPLE_BOT_TOKEN, SAMPLE_CHAT_ID);

    mocks.dispatchOutboundWebhook.mockRejectedValueOnce(
      new OutboundDeliveryError(
        `Webhook to https://api.telegram.org/bot${SAMPLE_BOT_TOKEN}/sendMessage failed with HTTP 401.`,
        false,
        401,
        { bodyPreview: '{"ok":false,"error_code":401,"description":"Unauthorized"}' },
      ),
    );

    const res = await deliverChatAlertToUrl(
      targetUrl,
      {
        repositoryFullName: "student-org/campus-app",
        prNumber: 12,
        findings: [{ severity: "HIGH", type: "XSS" }],
        isTest: true,
      },
      {
        expectedProvider: "telegram",
        maxRetries: 3,
        initialBackoffMs: 5,
      },
    );

    expect(res.success).toBe(false);
    expect(res.attempts).toBe(1);
    expect(mocks.delayMs).not.toHaveBeenCalled();
    expect(res.error).toContain("Invalid Telegram bot token (HTTP 401)");
    expect(res.error).not.toContain(SAMPLE_BOT_TOKEN);
  });
});
