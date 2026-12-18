"use server";

import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { revalidatePath } from "next/cache";
import { assertCan } from "@/lib/auth/permissions";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import {
  INCIDENT_ALERT_PROVIDERS,
  assertIncidentDestinationUrl,
  buildIncidentDestinationUrl,
  buildIncidentTriggerRequest,
  computeIncidentDedupKey,
  decryptIncidentDestinationUrl,
  deliverIncidentRequest,
  encryptIncidentDestinationUrl,
  maskIncidentDestinationUrl,
  maskIncidentSecrets,
  normalizeIncidentRegion,
  normalizeIncidentSeverity,
  type IncidentAlertProvider,
  type IncidentAlertSeverity,
  type IncidentRegion,
} from "@/lib/integrations/incident-alerts";

export interface IncidentAlertChannelView {
  id: string;
  name: string;
  provider: IncidentAlertProvider;
  maskedDestination: string;
  minSeverity: IncidentAlertSeverity;
  organizationLogin: string | null;
  enabled: boolean;
  lastStatus: string | null;
  lastError: string | null;
  lastSentAt: Date | null;
  createdAt: Date;
}

function toIncidentChannelView(row: {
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
}): IncidentAlertChannelView {
  const provider: IncidentAlertProvider = row.provider === "opsgenie" ? "opsgenie" : "pagerduty";
  return {
    id: row.id,
    name: row.name,
    provider,
    maskedDestination: row.maskedUrl,
    minSeverity: normalizeIncidentSeverity(row.minSeverity, "CRITICAL"),
    organizationLogin: row.organizationLogin,
    enabled: row.enabled,
    lastStatus: row.lastStatus,
    lastError: row.lastError,
    lastSentAt: row.lastSentAt,
    createdAt: row.createdAt,
  };
}

export async function getIncidentAlertChannels(): Promise<IncidentAlertChannelView[]> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) return [];

  const rows = await (prisma as any).chatAlertChannel?.findMany?.({
    where: {
      userId,
      provider: { in: [...INCIDENT_ALERT_PROVIDERS] },
    },
    orderBy: { createdAt: "desc" },
  });

  if (!Array.isArray(rows)) return [];
  return rows.map(toIncidentChannelView);
}

export async function createIncidentAlertChannel(input: {
  provider: IncidentAlertProvider;
  apiKey: string;
  region?: IncidentRegion | string;
  name?: string;
  minSeverity?: IncidentAlertSeverity | string;
  organizationLogin?: string | null;
}): Promise<{
  success: boolean;
  error?: string;
  channel?: IncidentAlertChannelView;
}> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  assertCan(session?.user, null, "settings:edit");

  if (!(INCIDENT_ALERT_PROVIDERS as readonly string[]).includes(input.provider)) {
    return { success: false, error: "Unsupported incident provider." };
  }

  let validatedUrl: string;
  try {
    validatedUrl = buildIncidentDestinationUrl({
      provider: input.provider,
      apiKey: input.apiKey,
      region: normalizeIncidentRegion(input.region),
    });
    assertIncidentDestinationUrl(validatedUrl, input.provider);
  } catch (err) {
    return {
      success: false,
      error: maskIncidentSecrets(
        err instanceof Error ? err.message : "Invalid incident destination configuration.",
      ),
    };
  }

  const normalizedSeverity = normalizeIncidentSeverity(input.minSeverity, "CRITICAL");
  const encryptedUrl = encryptIncidentDestinationUrl(validatedUrl);
  const maskedUrl = maskIncidentDestinationUrl(validatedUrl);

  const defaultNames: Record<IncidentAlertProvider, string> = {
    pagerduty: "PagerDuty On-Call Escalation",
    opsgenie: "Opsgenie On-Call Alerts",
  };
  const channelName = input.name?.trim() || defaultNames[input.provider];
  const orgLogin = input.organizationLogin?.trim() || null;

  const created = await prisma.chatAlertChannel.create({
    data: {
      userId,
      name: channelName,
      provider: input.provider,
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
    channel: toIncidentChannelView(created),
  };
}

export async function toggleIncidentAlertChannel(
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
    where: { id: channelId, userId, provider: { in: [...INCIDENT_ALERT_PROVIDERS] } },
  });
  if (!existing) {
    return { success: false, error: "Incident alert destination not found." };
  }

  await prisma.chatAlertChannel.update({
    where: { id: channelId },
    data: { enabled: Boolean(enabled) },
  });

  revalidatePath("/dashboard/settings");
  return { success: true };
}

export async function deleteIncidentAlertChannel(
  channelId: string,
): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  assertCan(session?.user, null, "settings:edit");

  const existing = await prisma.chatAlertChannel.findFirst({
    where: { id: channelId, userId, provider: { in: [...INCIDENT_ALERT_PROVIDERS] } },
  });
  if (!existing) {
    return { success: false, error: "Incident alert destination not found." };
  }

  await prisma.chatAlertChannel.delete({
    where: { id: channelId },
  });

  revalidatePath("/dashboard/settings");
  return { success: true };
}

export async function testIncidentAlertChannel(
  channelId: string,
): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  assertCan(session?.user, null, "settings:edit");

  const channel = await prisma.chatAlertChannel.findFirst({
    where: { id: channelId, userId, provider: { in: [...INCIDENT_ALERT_PROVIDERS] } },
  });
  if (!channel) {
    return { success: false, error: "Incident alert destination not found." };
  }

  const decrypted = decryptIncidentDestinationUrl(channel.encryptedUrl);
  if (!decrypted) {
    return { success: false, error: "Stored incident credentials could not be decrypted." };
  }

  let target;
  try {
    target = assertIncidentDestinationUrl(decrypted);
  } catch (err) {
    return {
      success: false,
      error: maskIncidentSecrets(
        err instanceof Error ? err.message : "Stored incident destination is invalid.",
      ),
    };
  }

  const minSeverity = normalizeIncidentSeverity(channel.minSeverity, "CRITICAL");
  const dedupKey = computeIncidentDedupKey(
    "SecureFlow/test-repository",
    `test-${channel.id}-${Date.now()}`,
  );
  const req = buildIncidentTriggerRequest({
    target,
    dedupKey,
    repositoryFullName: "SecureFlow/test-repository",
    prNumber: 1,
    finding: {
      severity: minSeverity,
      type: "Test On-Call Security Incident",
      fileLocation: "src/example.ts",
      lineStart: 12,
    },
    isTest: true,
  });

  const outcome = await deliverIncidentRequest(req, {
    provider: target.provider,
    maxRetries: 2,
  });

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
        action: outcome.success ? "INCIDENT_ALERT_TEST_SENT" : "INCIDENT_ALERT_TEST_FAILED",
        resource: `${target.provider}:${channel.name}`,
        decision: outcome.success ? "SUCCESS" : "FAILURE",
        metadata: {
          channelId: channel.id,
          channelName: channel.name,
          provider: target.provider,
          maskedDestination: channel.maskedUrl,
          dedupKey,
          attempts: outcome.attempts,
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
