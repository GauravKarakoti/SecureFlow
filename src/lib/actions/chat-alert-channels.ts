"use server";

import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { revalidatePath } from "next/cache";
import { assertCan } from "@/lib/auth/permissions";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import {
  CHAT_ALERT_PROVIDERS,
  assertChatAlertChannelUrl,
  decryptChatChannelUrl,
  deliverChatAlertToUrl,
  encryptChatChannelUrl,
  maskChatChannelUrl,
  normalizeChatAlertSeverity,
  type ChatAlertProvider,
  type ChatAlertSeverity,
} from "@/lib/integrations/chat-alert-channels";
import { buildTelegramEndpointUrl, maskTelegramSecrets } from "@/lib/integrations/telegram";

export interface ChatAlertChannelView {
  id: string;
  name: string;
  provider: ChatAlertProvider;
  maskedUrl: string;
  minSeverity: ChatAlertSeverity;
  organizationLogin: string | null;
  enabled: boolean;
  lastStatus: string | null;
  lastError: string | null;
  lastSentAt: Date | null;
  createdAt: Date;
}

function toChannelView(row: {
  id: string;
  name: string;
  provider: string;
  maskedUrl: string;
  minSeverity: string;
  organizationLogin: string | null;
  enabled: boolean;
  lastStatus: string | null;
  lastError: string | null;
  lastSentAt: Date | null;
  createdAt: Date;
}): ChatAlertChannelView {
  const provider: ChatAlertProvider = (CHAT_ALERT_PROVIDERS as readonly string[]).includes(
    row.provider,
  )
    ? (row.provider as ChatAlertProvider)
    : "slack";
  return {
    id: row.id,
    name: row.name,
    provider,
    maskedUrl: row.maskedUrl,
    minSeverity: normalizeChatAlertSeverity(row.minSeverity, "HIGH"),
    organizationLogin: row.organizationLogin,
    enabled: row.enabled,
    lastStatus: row.lastStatus,
    lastError: row.lastError,
    lastSentAt: row.lastSentAt,
    createdAt: row.createdAt,
  };
}

export async function getChatAlertChannels(): Promise<ChatAlertChannelView[]> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) return [];

  const rows = await (prisma as any).chatAlertChannel?.findMany?.({
    where: {
      userId,
      provider: { in: [...CHAT_ALERT_PROVIDERS] },
    },
    orderBy: { createdAt: "desc" },
  });

  if (!Array.isArray(rows)) return [];
  return rows.map(toChannelView);
}

export async function createChatAlertChannel(input: {
  url?: string;
  botToken?: string;
  chatId?: string;
  name?: string;
  minSeverity?: ChatAlertSeverity | string;
  provider?: ChatAlertProvider;
  organizationLogin?: string | null;
}): Promise<{
  success: boolean;
  error?: string;
  channel?: ChatAlertChannelView;
}> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  assertCan(session?.user, null, "settings:edit");

  const isTelegram =
    input.provider === "telegram" || (!input.url?.trim() && (input.botToken || input.chatId));

  let validated;
  try {
    const rawTarget = isTelegram
      ? buildTelegramEndpointUrl(input.botToken ?? "", input.chatId ?? "")
      : (input.url ?? "");
    validated = assertChatAlertChannelUrl(rawTarget, isTelegram ? "telegram" : input.provider);
  } catch (err) {
    return {
      success: false,
      error: maskTelegramSecrets(
        err instanceof Error ? err.message : "Invalid destination configuration.",
      ),
    };
  }

  const normalizedSeverity = normalizeChatAlertSeverity(input.minSeverity, "HIGH");
  const encryptedUrl = encryptChatChannelUrl(validated.url.toString());
  const maskedUrl = maskChatChannelUrl(validated.url.toString());

  const defaultNames: Record<ChatAlertProvider, string> = {
    slack: "Slack Security Alerts",
    discord: "Discord Security Alerts",
    teams: "Microsoft Teams Alerts",
    telegram: "Telegram Security Alerts",
  };
  const channelName = input.name?.trim() || defaultNames[validated.provider];
  const orgLogin = input.organizationLogin?.trim() || null;

  const created = await prisma.chatAlertChannel.create({
    data: {
      userId,
      name: channelName,
      provider: validated.provider,
      encryptedUrl,
      maskedUrl,
      minSeverity: normalizedSeverity,
      organizationLogin: orgLogin,
      enabled: true,
    },
  });

  revalidatePath("/dashboard/settings");
  return {
    success: true,
    channel: toChannelView(created),
  };
}

export async function toggleChatAlertChannel(
  channelId: string,
  enabled: boolean,
): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  assertCan(session?.user, null, "settings:edit");

  const existing = await prisma.chatAlertChannel.findFirst({
    where: { id: channelId, userId },
  });
  if (!existing) {
    return { success: false, error: "Chat alert channel not found." };
  }

  await prisma.chatAlertChannel.update({
    where: { id: channelId },
    data: { enabled: Boolean(enabled) },
  });

  revalidatePath("/dashboard/settings");
  return { success: true };
}

export async function deleteChatAlertChannel(
  channelId: string,
): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  assertCan(session?.user, null, "settings:edit");

  const existing = await prisma.chatAlertChannel.findFirst({
    where: { id: channelId, userId },
  });
  if (!existing) {
    return { success: false, error: "Chat alert channel not found." };
  }

  await prisma.chatAlertChannel.delete({
    where: { id: channelId },
  });

  revalidatePath("/dashboard/settings");
  return { success: true };
}

export async function testChatAlertChannel(
  channelId: string,
): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  assertCan(session?.user, null, "settings:edit");

  const channel = await prisma.chatAlertChannel.findFirst({
    where: { id: channelId, userId },
  });
  if (!channel) {
    return { success: false, error: "Chat alert channel not found." };
  }

  const decrypted = decryptChatChannelUrl(channel.encryptedUrl);
  if (!decrypted) {
    return { success: false, error: "Stored webhook URL could not be decrypted." };
  }

  const minSeverity = normalizeChatAlertSeverity(channel.minSeverity, "HIGH");
  const expectedProvider: ChatAlertProvider | undefined = (
    CHAT_ALERT_PROVIDERS as readonly string[]
  ).includes(channel.provider)
    ? (channel.provider as ChatAlertProvider)
    : undefined;

  const outcome = await deliverChatAlertToUrl(
    decrypted,
    {
      repositoryFullName: "SecureFlow/test-repository",
      prNumber: 1,
      minSeverity,
      findings: [
        {
          severity: minSeverity,
          type: "Test Security Finding",
          fileLocation: "src/example.ts",
          lineStart: 12,
        },
      ],
      isTest: true,
    },
    {
      expectedProvider,
      maxRetries: expectedProvider === "telegram" ? 2 : 1,
    },
  );

  await prisma.chatAlertChannel.update({
    where: { id: channel.id },
    data: {
      lastStatus: outcome.success ? "SUCCESS" : "FAILURE",
      lastError: outcome.success ? null : outcome.error || "Delivery failed",
      lastSentAt: new Date(),
    },
  });

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: outcome.success ? "CHAT_ALERT_TEST_SENT" : "CHAT_ALERT_TEST_FAILED",
        resource: `${channel.provider}:${channel.name}`,
        decision: outcome.success ? "SUCCESS" : "FAILURE",
        metadata: {
          channelId: channel.id,
          channelName: channel.name,
          provider: outcome.provider,
          maskedUrl: channel.maskedUrl,
          minSeverity,
          ...(outcome.error ? { error: outcome.error } : {}),
        },
      }),
    });
  } catch {
    // Non-blocking audit log write
  }

  revalidatePath("/dashboard/settings");
  return {
    success: outcome.success,
    ...(outcome.error ? { error: outcome.error } : {}),
  };
}

/**
 * Validates and delivers a one-off test message to unsaved Telegram Bot credentials
 * so teams can verify bot token and chat ID before or alongside saving.
 */
export async function testTelegramCredentials(input: {
  botToken: string;
  chatId: string;
  minSeverity?: ChatAlertSeverity | string;
}): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  assertCan(session?.user, null, "settings:edit");

  let targetUrl: string;
  try {
    targetUrl = buildTelegramEndpointUrl(input.botToken, input.chatId);
  } catch (err) {
    return {
      success: false,
      error: maskTelegramSecrets(
        err instanceof Error ? err.message : "Invalid Telegram credentials.",
      ),
    };
  }

  const minSeverity = normalizeChatAlertSeverity(input.minSeverity, "HIGH");
  const outcome = await deliverChatAlertToUrl(
    targetUrl,
    {
      repositoryFullName: "SecureFlow/test-repository",
      prNumber: 1,
      minSeverity,
      findings: [
        {
          severity: minSeverity,
          type: "Test Security Finding",
          fileLocation: "src/example.ts",
          lineStart: 12,
        },
      ],
      isTest: true,
    },
    {
      expectedProvider: "telegram",
      maxRetries: 2,
    },
  );

  return {
    success: outcome.success,
    ...(outcome.error ? { error: outcome.error } : {}),
  };
}
