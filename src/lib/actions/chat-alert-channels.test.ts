import { describe, it, expect, vi, beforeEach } from "vitest";

let session: { user: { id?: string; role?: string } } | null = {
  user: { id: "user-1", role: "ADMIN" },
};

const mocks = vi.hoisted(() => ({
  findMany: vi.fn(),
  findFirst: vi.fn(),
  create: vi.fn(),
  update: vi.fn(),
  del: vi.fn(),
  auditLogCreate: vi.fn(),
  revalidatePath: vi.fn(),
  deliverChatAlertToUrl: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: vi.fn(async () => session),
}));

vi.mock("next/cache", () => ({
  revalidatePath: mocks.revalidatePath,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    chatAlertChannel: {
      findMany: mocks.findMany,
      findFirst: mocks.findFirst,
      create: mocks.create,
      update: mocks.update,
      delete: mocks.del,
    },
    auditLog: {
      create: mocks.auditLogCreate,
    },
  },
}));

vi.mock("@/lib/integrations/chat-alert-channels", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/integrations/chat-alert-channels")>();
  return {
    ...actual,
    deliverChatAlertToUrl: mocks.deliverChatAlertToUrl,
  };
});

import {
  getChatAlertChannels,
  createChatAlertChannel,
  toggleChatAlertChannel,
  deleteChatAlertChannel,
  testChatAlertChannel,
} from "./chat-alert-channels";
import { encryptChatChannelUrl, maskChatChannelUrl } from "@/lib/integrations/chat-alert-channels";

const SLACK_URL = "https://hooks.slack.com/services/T10/B20/SECRET123";

describe("chat-alert-channels server actions (#2357)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    session = { user: { id: "user-1", role: "ADMIN" } };
    mocks.auditLogCreate.mockResolvedValue({});
  });

  it("creates an encrypted channel with masked URL and rejects SSRF host URLs", async () => {
    const badRes = await createChatAlertChannel({
      url: "https://169.254.169.254/latest/meta-data",
      minSeverity: "CRITICAL",
    });
    expect(badRes.success).toBe(false);
    expect(badRes.error).toMatch(/Invalid webhook host/);
    expect(mocks.create).not.toHaveBeenCalled();

    mocks.create.mockImplementationOnce(async ({ data }: any) => ({
      id: "ch-1",
      ...data,
      lastStatus: null,
      lastError: null,
      lastSentAt: null,
      createdAt: new Date(),
    }));

    const okRes = await createChatAlertChannel({
      name: "Security Slack",
      url: SLACK_URL,
      minSeverity: "CRITICAL",
      organizationLogin: "acme",
    });

    expect(okRes.success).toBe(true);
    expect(okRes.channel?.provider).toBe("slack");
    expect(okRes.channel?.maskedUrl).toBe("https://hooks.slack.com/services/••••••••");
    expect(okRes.channel?.maskedUrl).not.toContain("SECRET123");

    const dbPayload = mocks.create.mock.calls[0]![0].data;
    expect(dbPayload.encryptedUrl).toMatch(/^enc:v1:aes-256-gcm:/);
    expect(dbPayload.encryptedUrl).not.toContain("SECRET123");
    expect(dbPayload.minSeverity).toBe("CRITICAL");
    expect(dbPayload.organizationLogin).toBe("acme");
  });

  it("lists channels with only masked URLs (never returning encryptedUrl)", async () => {
    mocks.findMany.mockResolvedValueOnce([
      {
        id: "ch-1",
        name: "Alerts",
        provider: "slack",
        encryptedUrl: encryptChatChannelUrl(SLACK_URL),
        maskedUrl: maskChatChannelUrl(SLACK_URL),
        minSeverity: "HIGH",
        organizationLogin: null,
        enabled: true,
        lastStatus: null,
        lastError: null,
        lastSentAt: null,
        createdAt: new Date(),
      },
    ]);

    const channels = await getChatAlertChannels();
    expect(channels).toHaveLength(1);
    expect((channels[0] as any).encryptedUrl).toBeUndefined();
    expect(channels[0]!.maskedUrl).toBe("https://hooks.slack.com/services/••••••••");
  });

  it("sends a test alert for a saved channel and records audit log on failure", async () => {
    mocks.findFirst.mockResolvedValueOnce({
      id: "ch-1",
      userId: "user-1",
      name: "Security Slack",
      provider: "slack",
      encryptedUrl: encryptChatChannelUrl(SLACK_URL),
      maskedUrl: maskChatChannelUrl(SLACK_URL),
      minSeverity: "HIGH",
      enabled: true,
    });
    mocks.deliverChatAlertToUrl.mockResolvedValueOnce({
      provider: "slack",
      maskedUrl: maskChatChannelUrl(SLACK_URL),
      success: false,
      attempts: 1,
      error: "Chat webhook responded with HTTP 500",
    });
    mocks.update.mockResolvedValueOnce({});

    const res = await testChatAlertChannel("ch-1");
    expect(res.success).toBe(false);
    expect(res.error).toContain("HTTP 500");
    expect(mocks.auditLogCreate).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "CHAT_ALERT_TEST_FAILED",
          decision: "FAILURE",
        }),
      }),
    );
  });

  it("toggles and deletes owned channels", async () => {
    mocks.findFirst.mockResolvedValue({ id: "ch-1", userId: "user-1" });
    mocks.update.mockResolvedValue({});
    mocks.del.mockResolvedValue({});

    await expect(toggleChatAlertChannel("ch-1", false)).resolves.toEqual({ success: true });
    await expect(deleteChatAlertChannel("ch-1")).resolves.toEqual({ success: true });
  });
});
