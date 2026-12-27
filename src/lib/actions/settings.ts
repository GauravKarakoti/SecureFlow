"use server";

import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { revalidatePath } from "next/cache";
import {
  assertChatWebhookUrl,
  encryptWebhookUrl,
  decryptWebhookUrl,
  maskWebhookUrl,
  sendChatAlert,
  type ChatProvider,
} from "@/lib/integrations/chat-webhook";
import { assertSlackWebhookUrl, sendSlackAlert } from "@/lib/integrations/slack";
import { assertTeamsWebhookUrl, sendTeamsAlert, buildTeamsAlert } from "@/lib/integrations/teams";
import { buildBlockedSlackAlert } from "@/lib/integrations/notification-dispatcher";
import { generateApiToken, isValidScope } from "@/lib/auth/api-token";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { validateOutboundWebhookUrl } from "@/lib/webhooks/outbound-security";
import { generateOutboundWebhookSecret } from "@/lib/webhooks/outbound-signature";
import {
  deliverOutboundWebhook,
  isValidOutboundEvent,
  OUTBOUND_EVENT_TYPES,
  type OutboundEventType,
} from "@/lib/webhooks/outbound-dispatcher";
import { can, assertCan } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { enforceOrganizationLocksForRepositoryUpdate } from "@/lib/actions/org-policy";
import { DEFAULT_SKIP_LABEL } from "@/lib/scanner/gate-config";
import { normalizePrCommentFormat, type PrCommentFormat } from "@/lib/github/scan-report";
import { normalizeAllowedDomains } from "@/lib/github/commit-email-privacy";
import {
  resolveEffectiveSettings,
  type EffectiveResolvedSettings,
} from "@/lib/scanner/installation-settings";
import { normalizePresetIds } from "@/lib/policies/presets";
import { getInstallationSettings } from "@/lib/actions/installation-settings";
import { isValidTimeZone, normalizePreferredTimezone } from "@/lib/timezone";

export interface ChatWebhookStatus {
  isConfigured: boolean;
  provider?: ChatProvider | null;
  maskedUrl?: string | null;
}

export async function updateChatWebhook(
  url: string | null,
): Promise<{ success: boolean; provider?: ChatProvider }> {
  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "webhooks:manage");

  if (!url || url.trim() === "") {
    await prisma.user.update({
      where: { id: userId },
      data: {
        chatWebhookUrl: null,
      } as any,
    });
    revalidatePath("/dashboard/settings");
    return { success: true };
  }

  const { provider } = assertChatWebhookUrl(url);
  const encrypted = encryptWebhookUrl(url.trim());

  await prisma.user.update({
    where: { id: userId },
    data: {
      chatWebhookUrl: encrypted,
    } as any,
  });

  revalidatePath("/dashboard/settings");
  return { success: true, provider };
}

export async function getChatWebhookStatus(): Promise<ChatWebhookStatus> {
  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) {
    return { isConfigured: false, provider: null, maskedUrl: null };
  }

  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { chatWebhookUrl: true, slackWebhookUrl: true } as any,
  });

  const stored = (user as any)?.chatWebhookUrl || (user as any)?.slackWebhookUrl;
  if (!stored || typeof stored !== "string" || !stored.trim()) {
    return { isConfigured: false, provider: null, maskedUrl: null };
  }

  const decrypted = decryptWebhookUrl(stored.trim());
  if (!decrypted) {
    return { isConfigured: false, provider: null, maskedUrl: null };
  }

  try {
    const { provider } = assertChatWebhookUrl(decrypted);
    return {
      isConfigured: true,
      provider,
      maskedUrl: maskWebhookUrl(decrypted),
    };
  } catch {
    return { isConfigured: true, provider: null, maskedUrl: maskWebhookUrl(decrypted) };
  }
}

export async function testChatWebhook(
  rawUrl?: string | null,
): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  if (!session?.user?.id) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "webhooks:manage");

  try {
    let urlToTest = rawUrl?.trim();
    if (!urlToTest) {
      // Read saved webhook URL
      const user = await prisma.user.findUnique({
        where: { id: session.user.id },
        select: { chatWebhookUrl: true, slackWebhookUrl: true } as any,
      });
      const stored = (user as any)?.chatWebhookUrl || (user as any)?.slackWebhookUrl;
      if (!stored) {
        return { success: false, error: "No webhook URL configured to test." };
      }
      urlToTest = decryptWebhookUrl(stored.trim());
    }

    if (!urlToTest) {
      return { success: false, error: "No valid webhook URL found." };
    }

    const res = await sendChatAlert(urlToTest, {
      repositoryFullName: "SecureFlow/test-repository",
      count: 1,
      prNumber: 1,
    });

    return { success: res.success, error: res.error };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function updateSlackWebhook(url: string | null) {
  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "webhooks:manage");

  if (url !== null && url.trim() !== "") {
    assertSlackWebhookUrl(url);
  }

  await prisma.user.update({
    where: { id: userId },
    data: {
      slackWebhookUrl: url && url.trim() !== "" ? url.trim() : null,
    },
  });

  revalidatePath("/dashboard/settings");
  return { success: true };
}

export async function getSlackWebhook() {
  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) return null;

  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { slackWebhookUrl: true },
  });

  return user?.slackWebhookUrl || null;
}

export async function updateTeamsWebhook(url: string | null) {
  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "webhooks:manage");

  if (url !== null && url.trim() !== "") {
    assertTeamsWebhookUrl(url);
  }

  await prisma.user.update({
    where: { id: userId },
    data: {
      teamsWebhookUrl: url && url.trim() !== "" ? url.trim() : null,
    },
  });

  revalidatePath("/dashboard/settings");
  return { success: true };
}

export async function getTeamsWebhook() {
  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) return null;

  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { teamsWebhookUrl: true },
  });

  return user?.teamsWebhookUrl || null;
}

export async function testSlackWebhook(
  url?: string,
): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  if (!session?.user?.id) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "webhooks:manage");

  try {
    let targetUrl = url?.trim();
    if (!targetUrl) {
      const user = await prisma.user.findUnique({
        where: { id: session.user.id },
        select: { chatWebhookUrl: true, slackWebhookUrl: true } as any,
      });
      const stored = (user as any)?.chatWebhookUrl || (user as any)?.slackWebhookUrl;
      if (!stored) {
        return { success: false, error: "No webhook URL configured to test." };
      }
      targetUrl = decryptWebhookUrl(stored.trim());
    }

    if (!targetUrl) {
      return { success: false, error: "No valid webhook URL found." };
    }

    try {
      assertSlackWebhookUrl(targetUrl);
      const testMsg = buildBlockedSlackAlert("SecureFlow/test-repository", 1, [
        { severity: "CRITICAL", type: "Test Finding" },
      ]);
      const ok = await sendSlackAlert(targetUrl, testMsg);
      if (!ok) {
        return { success: false, error: "Slack endpoint rejected the test payload or timed out." };
      }
      return { success: true };
    } catch {
      const res = await sendChatAlert(targetUrl, {
        repositoryFullName: "SecureFlow/test-repository",
        count: 1,
        prNumber: 1,
      });
      if (!res.success) {
        return {
          success: false,
          error: res.error || "Chat webhook endpoint rejected the test payload.",
        };
      }
      return { success: true };
    }
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function testTeamsWebhook(url: string): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  if (!session?.user?.id) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "webhooks:manage");

  try {
    assertTeamsWebhookUrl(url);
    const testCard = buildTeamsAlert({
      repositoryFullName: "SecureFlow/test-repository",
      prNumber: 1,
      findings: [{ severity: "CRITICAL", type: "Test Finding" }],
    });
    const ok = await sendTeamsAlert(url.trim(), testCard);
    if (!ok) {
      return {
        success: false,
        error: "Microsoft Teams endpoint rejected the test payload or timed out.",
      };
    }
    return { success: true };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function updateVoiceAlerts(enabled: boolean): Promise<{ success: boolean }> {
  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "settings:edit");

  await prisma.user.update({
    where: { id: userId },
    data: { voiceAlertsEnabled: Boolean(enabled) },
  });

  revalidatePath("/dashboard/settings");
  return { success: true };
}

export async function getVoiceAlerts(): Promise<boolean> {
  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) return false;

  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { voiceAlertsEnabled: true },
  });

  return user?.voiceAlertsEnabled ?? false;
}

export interface RepoBadgeSetting {
  id: string;
  fullName: string;
  owner: string;
  publicBadgeEnabled: boolean;
  codeScanningEnabled: boolean;
  codeScanningWarning?: string | null;
  latestStatus?: string | null;
  baselineScanEnabled?: boolean;
  baselineFrequency?: string;
  baselineFileLimit?: number;
  lastBaselineScanAt?: Date | null;
  lastBaselineScanStatus?: string | null;
  enabledPresets?: string[];
  skipDrafts?: boolean | null;
  skipLabelEnabled?: boolean;
  skipLabel?: string;
  commentOnClean?: boolean | null;
  statusLabelsEnabled?: boolean;
  requestChangesOnCritical?: boolean;
  commitEmailCheckEnabled?: boolean;
  commitEmailAllowedDomains?: string[];
  effectiveSettings?: EffectiveResolvedSettings;
}

export async function getUserRepositoriesWithBadgeStatus(): Promise<RepoBadgeSetting[]> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) return [];

  const [repos, installationSettings] = await Promise.all([
    prisma.repository.findMany({
      where: { userId, isActive: true },
      select: {
        id: true,
        fullName: true,
        owner: true,
        publicBadgeEnabled: true,
        codeScanningEnabled: true,
        codeScanningWarning: true,
        baselineScanEnabled: true,
        baselineFrequency: true,
        baselineFileLimit: true,
        lastBaselineScanAt: true,
        lastBaselineScanStatus: true,
        enabledPresets: true,
        skipDrafts: true,
        skipLabelEnabled: true,
        skipLabel: true,
        commentOnClean: true,
        statusLabelsEnabled: true,
        requestChangesOnCritical: true,
        commitEmailCheckEnabled: true,
        commitEmailAllowedDomains: true,
        pullRequests: {
          orderBy: { createdAt: "desc" },
          take: 1,
          select: {
            status: true,
            scanResults: {
              orderBy: { createdAt: "desc" },
              take: 1,
              select: { gateConfig: true },
            },
          },
        },
      },
      orderBy: { fullName: "asc" },
    }),
    getInstallationSettings("default"),
  ]);

  return (
    repos as Array<{
      id: string;
      fullName: string;
      owner: string;
      publicBadgeEnabled: boolean;
      codeScanningEnabled: boolean;
      codeScanningWarning?: string | null;
      baselineScanEnabled?: boolean;
      baselineFrequency?: string;
      baselineFileLimit?: number;
      lastBaselineScanAt?: Date | null;
      lastBaselineScanStatus?: string | null;
      enabledPresets?: string[];
      skipDrafts?: boolean | null;
      skipLabelEnabled?: boolean;
      skipLabel?: string;
      commentOnClean?: boolean | null;
      statusLabelsEnabled?: boolean;
      requestChangesOnCritical?: boolean;
      commitEmailCheckEnabled?: boolean;
      commitEmailAllowedDomains?: string[];
      pullRequests: Array<{
        status: string;
        scanResults?: Array<{ gateConfig?: any }>;
      }>;
    }>
  ).map((repo) => {
    const latestGateConfig = repo.pullRequests[0]?.scanResults?.[0]?.gateConfig ?? null;
    const effectiveSettings = resolveEffectiveSettings(latestGateConfig, installationSettings, {
      skipDrafts: repo.skipDrafts ?? null,
      skipLabelEnabled: repo.skipLabelEnabled ?? true,
      skipLabel: repo.skipLabel ?? DEFAULT_SKIP_LABEL,
      commentOnClean: repo.commentOnClean ?? null,
    });

    const effectiveCommentOnClean =
      typeof repo.commentOnClean === "boolean"
        ? repo.commentOnClean
        : typeof latestGateConfig?.commentOnClean === "boolean"
          ? latestGateConfig.commentOnClean
          : true;

    return {
      id: repo.id,
      fullName: repo.fullName,
      owner: repo.owner,
      publicBadgeEnabled: repo.publicBadgeEnabled,
      codeScanningEnabled: repo.codeScanningEnabled,
      codeScanningWarning: repo.codeScanningWarning ?? null,
      latestStatus: repo.pullRequests[0]?.status ?? null,
      baselineScanEnabled: repo.baselineScanEnabled ?? false,
      baselineFrequency: repo.baselineFrequency ?? "weekly",
      baselineFileLimit: repo.baselineFileLimit ?? 50,
      lastBaselineScanAt: repo.lastBaselineScanAt ?? null,
      lastBaselineScanStatus: repo.lastBaselineScanStatus ?? null,
      enabledPresets: normalizePresetIds(repo.enabledPresets),
      skipDrafts: repo.skipDrafts ?? null,
      skipLabelEnabled: repo.skipLabelEnabled ?? true,
      skipLabel: repo.skipLabel || DEFAULT_SKIP_LABEL,
      commentOnClean: effectiveCommentOnClean,
      statusLabelsEnabled: repo.statusLabelsEnabled ?? false,
      requestChangesOnCritical: repo.requestChangesOnCritical ?? false,
      commitEmailCheckEnabled: repo.commitEmailCheckEnabled ?? false,
      commitEmailAllowedDomains: Array.isArray(repo.commitEmailAllowedDomains)
        ? repo.commitEmailAllowedDomains
        : [],
      effectiveSettings,
    };
  });
}

export async function updateRepositoryPublicBadge(
  repositoryId: string,
  enabled: boolean,
): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "settings:edit");

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId },
  });

  if (!repo) {
    return { success: false, error: "Repository not found or unauthorized" };
  }

  await prisma.repository.update({
    where: { id: repositoryId },
    data: { publicBadgeEnabled: Boolean(enabled) },
  });

  revalidatePath("/dashboard/settings");
  return { success: true };
}

export async function updateRepositoryCodeScanning(
  repositoryId: string,
  enabled: boolean,
): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "settings:edit");

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId },
  });

  if (!repo) {
    return { success: false, error: "Repository not found or unauthorized" };
  }

  await prisma.repository.update({
    where: { id: repositoryId },
    data: {
      codeScanningEnabled: Boolean(enabled),
      ...(enabled ? {} : { codeScanningWarning: null }),
    },
  });

  revalidatePath("/dashboard/settings");
  return { success: true };
}

/**
 * Enable or disable opt-in PR review blocking (`REQUEST_CHANGES` on CRITICAL findings, #2728).
 */
export async function updateRepositoryRequestChangesOnCritical(
  repositoryId: string,
  enabled: boolean,
): Promise<{ success: boolean; requestChangesOnCritical?: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "settings:edit");

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId },
    select: {
      id: true,
      fullName: true,
      owner: true,
      userId: true,
      requestChangesOnCritical: true,
    },
  });

  if (!repo) {
    return { success: false, error: "Repository not found or unauthorized" };
  }

  const nextValue = Boolean(enabled);
  const lockCheck = await enforceOrganizationLocksForRepositoryUpdate({
    userId,
    repository: repo,
    patch: { settings: { requestChangesOnCritical: nextValue } },
  });
  if (!lockCheck.allowed) {
    return { success: false, error: lockCheck.error };
  }

  await prisma.repository.update({
    where: { id: repositoryId },
    data: { requestChangesOnCritical: nextValue } as any,
  });

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "REPOSITORY_REQUEST_CHANGES_CRITICAL_UPDATE",
        resource: `repository:${repo.fullName}`,
        metadata: { repositoryId, requestChangesOnCritical: nextValue },
      }),
    });
  } catch {
    // Non-fatal
  }

  revalidatePath("/dashboard/settings");
  return { success: true, requestChangesOnCritical: nextValue };
}

/**
 * Enable or disable framework policy presets for a specific repository (#2166).
 */
export async function updateRepositoryPresets(
  repositoryId: string,
  enabledPresets: string[],
): Promise<{ success: boolean; enabledPresets?: string[]; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "policies:edit");

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId },
    select: { id: true, fullName: true, owner: true, userId: true, enabledPresets: true },
  });

  if (!repo) {
    return { success: false, error: "Repository not found or unauthorized" };
  }

  const normalized = normalizePresetIds(enabledPresets);
  const lockCheck = await enforceOrganizationLocksForRepositoryUpdate({
    userId,
    repository: repo,
    patch: { settings: { enabledPresets: normalized } },
  });
  if (!lockCheck.allowed) {
    return { success: false, error: lockCheck.error };
  }

  await prisma.repository.update({
    where: { id: repositoryId },
    data: { enabledPresets: normalized },
  });

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "REPOSITORY_PRESETS_UPDATE",
        resource: `repository:${repo.fullName}`,
        metadata: { repositoryId, enabledPresets: normalized },
      }),
    });
  } catch (err) {
    console.warn("[Settings] Audit log recording failed for preset update:", err);
  }

  revalidatePath("/dashboard/settings");
  return { success: true, enabledPresets: normalized };
}

/**
 * Updates per-repository PR skip settings (draft PR skipping and label-based skipping, #2369).
 */
export async function updateRepositoryScanSkipSettings(
  repositoryId: string,
  input: {
    skipDrafts?: boolean | null;
    skipLabelEnabled?: boolean;
    skipLabel?: string;
  },
): Promise<{
  success: boolean;
  skipDrafts?: boolean | null;
  skipLabelEnabled?: boolean;
  skipLabel?: string;
  error?: string;
}> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "settings:edit");

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId },
    select: {
      id: true,
      fullName: true,
      owner: true,
      userId: true,
      skipDrafts: true,
      skipLabelEnabled: true,
      skipLabel: true,
    },
  });

  if (!repo) {
    return { success: false, error: "Repository not found or unauthorized" };
  }

  const updateData: {
    skipDrafts?: boolean | null;
    skipLabelEnabled?: boolean;
    skipLabel?: string;
  } = {};

  if (input.skipDrafts !== undefined) {
    const lockCheck = await enforceOrganizationLocksForRepositoryUpdate({
      userId,
      repository: repo,
      patch: { settings: { skipDrafts: input.skipDrafts } },
    });
    if (!lockCheck.allowed) {
      return {
        success: false,
        error: lockCheck.error,
      };
    }

    const installationSettings = await getInstallationSettings("default");
    if (
      installationSettings?.lockedSettings?.includes("skipDrafts") &&
      typeof installationSettings.skipDrafts === "boolean"
    ) {
      return {
        success: false,
        error: "Draft PR skipping is locked by administrator baseline settings.",
      };
    }
    updateData.skipDrafts = input.skipDrafts === null ? null : Boolean(input.skipDrafts);
  }

  if (input.skipLabelEnabled !== undefined) {
    updateData.skipLabelEnabled = Boolean(input.skipLabelEnabled);
  }

  if (input.skipLabel !== undefined) {
    const trimmed = input.skipLabel.trim();
    if (!trimmed || trimmed.length > 50) {
      return {
        success: false,
        error: "Skip label must be between 1 and 50 characters.",
      };
    }
    updateData.skipLabel = trimmed;
  }

  const updated = (await prisma.repository.update({
    where: { id: repositoryId },
    data: updateData,
    select: {
      skipDrafts: true,
      skipLabelEnabled: true,
      skipLabel: true,
    },
  })) as {
    skipDrafts: boolean | null;
    skipLabelEnabled: boolean;
    skipLabel: string;
  };

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "REPOSITORY_SKIP_SETTINGS_UPDATE",
        resource: `repository:${repo.fullName}`,
        metadata: {
          repositoryId,
          skipDrafts: updated.skipDrafts,
          skipLabelEnabled: updated.skipLabelEnabled,
          skipLabel: updated.skipLabel,
        },
      }),
    });
  } catch (err) {
    console.warn("[Settings] Audit log recording failed for skip settings update:", err);
  }

  revalidatePath("/dashboard/settings");
  return {
    success: true,
    skipDrafts: updated.skipDrafts,
    skipLabelEnabled: updated.skipLabelEnabled,
    skipLabel: updated.skipLabel,
  };
}

/**
 * Updates whether clean scans (zero findings) post a PR summary comment (#2721).
 */
export async function updateRepositoryCommentOnClean(
  repositoryId: string,
  commentOnClean: boolean | null,
): Promise<{
  success: boolean;
  commentOnClean?: boolean | null;
  error?: string;
}> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "settings:edit");

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId },
    select: {
      id: true,
      fullName: true,
    },
  });

  if (!repo) {
    return { success: false, error: "Repository not found or unauthorized" };
  }

  const nextValue = commentOnClean === null ? null : Boolean(commentOnClean);
  const updated = (await prisma.repository.update({
    where: { id: repositoryId },
    data: { commentOnClean: nextValue },
    select: { commentOnClean: true },
  })) as { commentOnClean: boolean | null };

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "REPOSITORY_CLEAN_COMMENT_SETTING_UPDATE",
        resource: `repository:${repo.fullName}`,
        metadata: {
          repositoryId,
          commentOnClean: updated.commentOnClean,
        },
      }),
    });
  } catch (err) {
    console.warn("[Settings] Audit log recording failed for commentOnClean update:", err);
  }

  revalidatePath("/dashboard/settings");
  return {
    success: true,
    commentOnClean: updated.commentOnClean,
  };
}

/**
 * Enable or disable automatic PR status labels (`secureflow: blocked`, `secureflow: warnings`,
 * `secureflow: clean`) for a specific repository (#2727). Off by default.
 */
export async function updateRepositoryStatusLabels(
  repositoryId: string,
  enabled: boolean,
): Promise<{ success: boolean; statusLabelsEnabled?: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "settings:edit");

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId },
    select: {
      id: true,
      fullName: true,
      owner: true,
      userId: true,
      requestChangesOnCritical: true,
    },
  });

  if (!repo) {
    return { success: false, error: "Repository not found or unauthorized" };
  }

  const nextValue = Boolean(enabled);
  const lockCheck = await enforceOrganizationLocksForRepositoryUpdate({
    userId,
    repository: repo,
    patch: { settings: { requestChangesOnCritical: nextValue } },
  });
  if (!lockCheck.allowed) {
    return { success: false, error: lockCheck.error };
  }

  await prisma.repository.update({
    where: { id: repositoryId },
    data: { statusLabelsEnabled: nextValue },
  });

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "REPOSITORY_STATUS_LABELS_UPDATE",
        resource: `repository:${repo.fullName}`,
        metadata: { repositoryId, statusLabelsEnabled: nextValue },
      }),
    });
  } catch (err) {
    console.warn("[Settings] Audit log recording failed for status labels update:", err);
  }

  revalidatePath("/dashboard/settings");
  return { success: true, statusLabelsEnabled: nextValue };
}

/**
 * Enable or disable per-repository commit email privacy check (#3001) and optionally
 * update allowlisted company email domains. Off by default; private repos skipped by default.
 */
export async function updateRepositoryCommitEmailSettings(
  repositoryId: string,
  settings: { enabled?: boolean; allowedDomains?: string[] },
): Promise<{
  success: boolean;
  commitEmailCheckEnabled?: boolean;
  commitEmailAllowedDomains?: string[];
  error?: string;
}> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "settings:edit");

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId },
    select: {
      id: true,
      fullName: true,
      owner: true,
      userId: true,
      commitEmailCheckEnabled: true,
      commitEmailAllowedDomains: true,
    },
  });

  if (!repo) {
    return { success: false, error: "Repository not found or unauthorized" };
  }

  const nextEnabled =
    typeof settings.enabled === "boolean"
      ? settings.enabled
      : (repo.commitEmailCheckEnabled ?? false);

  if (typeof settings.enabled === "boolean") {
    const lockCheck = await enforceOrganizationLocksForRepositoryUpdate({
      userId,
      repository: repo,
      patch: { settings: { commitEmailCheckEnabled: nextEnabled } },
    });
    if (!lockCheck.allowed) {
      return { success: false, error: lockCheck.error };
    }
  }
  const nextDomains =
    settings.allowedDomains !== undefined
      ? normalizeAllowedDomains(settings.allowedDomains)
      : (repo.commitEmailAllowedDomains ?? []);

  await prisma.repository.update({
    where: { id: repositoryId },
    data: {
      commitEmailCheckEnabled: nextEnabled,
      commitEmailAllowedDomains: nextDomains,
    },
  });

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "REPOSITORY_COMMIT_EMAIL_PRIVACY_UPDATE",
        resource: `repository:${repo.fullName}`,
        metadata: {
          repositoryId,
          commitEmailCheckEnabled: nextEnabled,
          allowedDomainsCount: nextDomains.length,
        },
      }),
    });
  } catch (err) {
    console.warn("[Settings] Audit log recording failed for commit email settings update:", err);
  }

  revalidatePath("/dashboard/settings");
  return {
    success: true,
    commitEmailCheckEnabled: nextEnabled,
    commitEmailAllowedDomains: nextDomains,
  };
}

export async function getWeeklyDigestPreference(): Promise<boolean> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) return true;

  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { weeklyDigestEnabled: true },
  });

  return user?.weeklyDigestEnabled ?? true;
}

export async function updateWeeklyDigestPreference(
  enabled: boolean,
): Promise<{ success: boolean; enabled: boolean }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "settings:edit");

  const updated = await prisma.user.update({
    where: { id: userId },
    data: { weeklyDigestEnabled: Boolean(enabled) },
    select: { weeklyDigestEnabled: true },
  });

  revalidatePath("/dashboard/settings");
  revalidatePath("/dashboard/digest");
  return { success: true, enabled: updated.weeklyDigestEnabled };
}

// ─── PR Comment Format (#2540) ───────────────────────────────────────────────

export async function getPrCommentFormat(): Promise<PrCommentFormat> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) return "detailed";

  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { prCommentFormat: true },
  });

  return normalizePrCommentFormat(user?.prCommentFormat);
}

export async function updatePrCommentFormat(
  format: PrCommentFormat,
): Promise<{ success: boolean; format: PrCommentFormat }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "settings:edit");

  if (format !== "detailed" && format !== "compact") {
    throw new Error("PR comment format must be 'detailed' or 'compact'");
  }

  const updated = await prisma.user.update({
    where: { id: userId },
    data: { prCommentFormat: format },
    select: { prCommentFormat: true },
  });

  revalidatePath("/dashboard/settings");
  return { success: true, format: normalizePrCommentFormat(updated.prCommentFormat) };
}

// ─── Display Timezone Preference (#2590) ──────────────────────────────────────

export async function getTimezonePreference(): Promise<string | null> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) return null;

  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { preferredTimezone: true },
  });

  return normalizePreferredTimezone(user?.preferredTimezone);
}

export async function updateTimezonePreference(
  timezone: string | null,
): Promise<{ success: boolean; timezone: string | null }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "settings:edit");

  if (timezone !== null && timezone !== "" && !isValidTimeZone(timezone)) {
    throw new Error("Invalid timezone identifier");
  }

  const normalized = normalizePreferredTimezone(timezone);

  const updated = await prisma.user.update({
    where: { id: userId },
    data: { preferredTimezone: normalized },
    select: { preferredTimezone: true },
  });

  revalidatePath("/dashboard", "layout");
  revalidatePath("/dashboard/settings");
  return { success: true, timezone: normalizePreferredTimezone(updated.preferredTimezone) };
}

// ─── Personal API Tokens (#1867) ─────────────────────────────────────────────

export interface ApiTokenItem {
  id: string;
  name: string;
  tokenPrefix: string;
  scopes: string[];
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  createdAt: string;
}

export interface CreateApiTokenInput {
  name: string;
  scopes: string[];
  expiresInDays?: number | null;
  customExpiresAt?: string | null;
}

export interface CreateApiTokenResult {
  success: boolean;
  token?: string;
  tokenItem?: ApiTokenItem;
  error?: string;
}

export interface RevokeApiTokenResult {
  success: boolean;
  error?: string;
}

export async function getApiTokens(): Promise<ApiTokenItem[]> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) return [];

  const tokens = await prisma.apiToken.findMany({
    where: { userId },
    orderBy: { createdAt: "desc" },
    select: {
      id: true,
      name: true,
      tokenPrefix: true,
      scopes: true,
      expiresAt: true,
      revokedAt: true,
      lastUsedAt: true,
      lastUsedIp: true,
      createdAt: true,
    },
  });

  return (
    tokens as Array<{
      id: string;
      name: string;
      tokenPrefix: string;
      scopes: string[];
      expiresAt: Date | null;
      revokedAt: Date | null;
      lastUsedAt: Date | null;
      lastUsedIp: string | null;
      createdAt: Date;
    }>
  ).map((t) => ({
    id: t.id,
    name: t.name,
    tokenPrefix: t.tokenPrefix,
    scopes: t.scopes,
    expiresAt: t.expiresAt ? t.expiresAt.toISOString() : null,
    revokedAt: t.revokedAt ? t.revokedAt.toISOString() : null,
    lastUsedAt: t.lastUsedAt ? t.lastUsedAt.toISOString() : null,
    lastUsedIp: t.lastUsedIp,
    createdAt: t.createdAt.toISOString(),
  }));
}

export async function createApiToken(input: CreateApiTokenInput): Promise<CreateApiTokenResult> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "api_tokens:manage")) {
    return {
      success: false,
      error: "Permission denied: Only administrators can create API tokens.",
    };
  }

  const name = input?.name?.trim();
  if (!name || name.length < 1 || name.length > 100) {
    return {
      success: false,
      error: "Token name must be between 1 and 100 characters.",
    };
  }

  const rawScopes = Array.isArray(input?.scopes) ? input.scopes : [];
  const validScopes = rawScopes.filter((s) => isValidScope(s));
  if (validScopes.length === 0) {
    return {
      success: false,
      error: "At least one valid scope must be selected.",
    };
  }

  let expiresAt: Date | null = null;
  if (typeof input.expiresInDays === "number" && input.expiresInDays > 0) {
    expiresAt = new Date(Date.now() + input.expiresInDays * 24 * 60 * 60 * 1000);
  } else if (input.customExpiresAt) {
    const customDate = new Date(input.customExpiresAt);
    if (isNaN(customDate.getTime()) || customDate.getTime() <= Date.now()) {
      return {
        success: false,
        error: "Custom expiry date must be a valid future date.",
      };
    }
    expiresAt = customDate;
  } else {
    expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
  }

  const { token, tokenPrefix, tokenHash } = generateApiToken();

  const created = await prisma.apiToken.create({
    data: {
      userId,
      name,
      tokenHash,
      tokenPrefix,
      scopes: validScopes,
      expiresAt,
    },
  });

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "API_TOKEN_CREATE",
        resource: `api_token:${created.id}`,
        decision: "ALLOW",
        metadata: {
          tokenId: created.id,
          tokenName: created.name,
          tokenPrefix: created.tokenPrefix,
          scopes: created.scopes,
          expiresAt: expiresAt ? expiresAt.toISOString() : null,
        },
      }),
    });
  } catch (err) {
    console.error("Failed to write audit log for token creation:", err);
  }

  revalidatePath("/dashboard/settings");

  return {
    success: true,
    token,
    tokenItem: {
      id: created.id,
      name: created.name,
      tokenPrefix: created.tokenPrefix,
      scopes: created.scopes,
      expiresAt: created.expiresAt ? created.expiresAt.toISOString() : null,
      revokedAt: null,
      lastUsedAt: null,
      lastUsedIp: null,
      createdAt: created.createdAt.toISOString(),
    },
  };
}

export async function revokeApiToken(tokenId: string): Promise<RevokeApiTokenResult> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "api_tokens:manage")) {
    return {
      success: false,
      error: "Permission denied: Only administrators can revoke API tokens.",
    };
  }

  const token = await prisma.apiToken.findFirst({
    where: { id: tokenId, userId },
  });

  if (!token) {
    return {
      success: false,
      error: "API token not found or unauthorized.",
    };
  }

  if (token.revokedAt !== null) {
    return { success: true };
  }

  await prisma.apiToken.update({
    where: { id: tokenId },
    data: { revokedAt: new Date() },
  });

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "API_TOKEN_REVOKE",
        resource: `api_token:${token.id}`,
        decision: "ALLOW",
        metadata: {
          tokenId: token.id,
          tokenName: token.name,
          tokenPrefix: token.tokenPrefix,
        },
      }),
    });
  } catch (err) {
    console.error("Failed to write audit log for token revocation:", err);
  }

  revalidatePath("/dashboard/settings");

  return { success: true };
}

// ─── Outbound Webhooks (#1866) ───────────────────────────────────────────────

export interface OutboundWebhookView {
  id: string;
  url: string;
  events: string[];
  description?: string | null;
  enabled: boolean;
  createdAt: Date;
  updatedAt: Date;
  latestDelivery?: {
    id: string;
    event: string;
    statusCode?: number | null;
    error?: string | null;
    attempts: number;
    deliveredAt?: Date | null;
    createdAt: Date;
  } | null;
}

export interface OutboundWebhookDeliveryView {
  id: string;
  webhookId: string;
  eventId: string;
  event: string;
  statusCode?: number | null;
  error?: string | null;
  attempts: number;
  deliveredAt?: Date | null;
  createdAt: Date;
}

export async function getOutboundWebhooks(): Promise<OutboundWebhookView[]> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) return [];

  const webhooks = await prisma.outboundWebhook.findMany({
    where: { userId },
    orderBy: { createdAt: "desc" },
    include: {
      deliveries: {
        orderBy: { createdAt: "desc" },
        take: 1,
      },
    },
  });

  return webhooks.map((w: any) => ({
    id: w.id,
    url: w.url,
    events: w.events,
    description: w.description,
    enabled: w.enabled,
    createdAt: w.createdAt,
    updatedAt: w.updatedAt,
    latestDelivery: w.deliveries[0]
      ? {
          id: w.deliveries[0].id,
          event: w.deliveries[0].event,
          statusCode: w.deliveries[0].statusCode,
          error: w.deliveries[0].error,
          attempts: w.deliveries[0].attempts,
          deliveredAt: w.deliveries[0].deliveredAt,
          createdAt: w.deliveries[0].createdAt,
        }
      : null,
  }));
}

export async function createOutboundWebhook(input: {
  url: string;
  events: string[];
  description?: string;
}): Promise<{
  success: boolean;
  error?: string;
  webhook?: {
    id: string;
    url: string;
    events: string[];
    description?: string | null;
    secret: string;
  };
}> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "webhooks:manage");

  if (!Array.isArray(input.events) || input.events.length === 0) {
    return { success: false, error: "Please select at least one event." };
  }

  const validEvents = input.events.filter(isValidOutboundEvent);
  if (validEvents.length === 0) {
    return {
      success: false,
      error: `Invalid events selected. Allowed events: ${OUTBOUND_EVENT_TYPES.join(", ")}`,
    };
  }

  const validation = await validateOutboundWebhookUrl(input.url);
  if (!validation.ok) {
    return { success: false, error: validation.error };
  }

  const secret = generateOutboundWebhookSecret();

  const created = await prisma.outboundWebhook.create({
    data: {
      userId,
      url: validation.url!.toString(),
      secret,
      events: validEvents,
      description: input.description?.trim() || null,
      enabled: true,
    },
  });

  revalidatePath("/dashboard/settings");

  return {
    success: true,
    webhook: {
      id: created.id,
      url: created.url,
      events: created.events,
      description: created.description,
      secret,
    },
  };
}

export async function deleteOutboundWebhook(
  webhookId: string,
): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "webhooks:manage");

  const webhook = await prisma.outboundWebhook.findFirst({
    where: { id: webhookId, userId },
  });

  if (!webhook) {
    return { success: false, error: "Webhook not found or unauthorized." };
  }

  await prisma.outboundWebhook.delete({
    where: { id: webhookId },
  });

  revalidatePath("/dashboard/settings");
  return { success: true };
}

export async function toggleOutboundWebhook(
  webhookId: string,
  enabled: boolean,
): Promise<{ success: boolean; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "webhooks:manage");

  const webhook = await prisma.outboundWebhook.findFirst({
    where: { id: webhookId, userId },
  });

  if (!webhook) {
    return { success: false, error: "Webhook not found or unauthorized." };
  }

  await prisma.outboundWebhook.update({
    where: { id: webhookId },
    data: { enabled: Boolean(enabled) },
  });

  revalidatePath("/dashboard/settings");
  return { success: true };
}

export async function getOutboundWebhookDeliveries(
  webhookId: string,
  limit: number = 20,
): Promise<OutboundWebhookDeliveryView[]> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) return [];

  const webhook = await prisma.outboundWebhook.findFirst({
    where: { id: webhookId, userId },
  });

  if (!webhook) return [];

  const deliveries = await prisma.outboundWebhookDelivery.findMany({
    where: { webhookId },
    orderBy: { createdAt: "desc" },
    take: limit,
  });

  return deliveries.map((d: any) => ({
    id: d.id,
    webhookId: d.webhookId,
    eventId: d.eventId,
    event: d.event,
    statusCode: d.statusCode,
    error: d.error,
    attempts: d.attempts,
    deliveredAt: d.deliveredAt,
    createdAt: d.createdAt,
  }));
}

export async function testOutboundWebhook(webhookId: string): Promise<{
  success: boolean;
  statusCode?: number | null;
  error?: string | null;
  attempts: number;
}> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveUser, null, "webhooks:manage");

  const webhook = await prisma.outboundWebhook.findFirst({
    where: { id: webhookId, userId },
  });

  if (!webhook) {
    return { success: false, error: "Webhook not found.", attempts: 0 };
  }

  const testEnvelope = {
    id: `evt_test_${crypto.randomUUID()}`,
    event: (webhook.events[0] || "scan.completed") as OutboundEventType,
    timestamp: new Date().toISOString(),
    data: {
      test: true,
      repository: "secureflow/test-ping",
      prNumber: 1,
      commitSha: "0000000000000000000000000000000000000000",
      decision: "PASS",
      totalFindings: 0,
      severityCounts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
      findings: [],
    },
  };

  const outcome = await deliverOutboundWebhook(webhook, testEnvelope, {
    maxAttempts: 2,
    initialBackoffMs: 200,
  });

  revalidatePath("/dashboard/settings");
  return outcome;
}
