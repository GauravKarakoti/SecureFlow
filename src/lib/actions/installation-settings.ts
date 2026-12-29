"use server";

import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { revalidatePath } from "next/cache";
import { assertCan } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import {
  type InstallationSettingsDto,
  type EffectiveResolvedSettings,
  resolveEffectiveSettings,
  buildEffectiveGateConfig,
  LOCKABLE_SETTING_KEYS,
} from "@/lib/scanner/installation-settings";
import { parseGateLevel } from "@/lib/scanner/gate-config";
import { parseConfidence } from "@/lib/confidence";
import { parseBudgetExhaustedAction, parseMonthlyTokenBudget } from "@/lib/limits/token-budget";
import {
  SecretLivenessAcknowledgementError,
  validateLivenessAcknowledgement,
} from "@/lib/security/secret-liveness";

/**
 * Fetch installation settings baseline for a given installation ID (default: "default").
 */
export async function getInstallationSettings(
  installationId: string = "default",
): Promise<InstallationSettingsDto> {
  let settings = await prisma.installationSettings.findUnique({
    where: { installationId },
  });

  if (!settings && installationId !== "default") {
    settings = await prisma.installationSettings.findUnique({
      where: { installationId: "default" },
    });
  }

  if (!settings) {
    return {
      installationId,
      gateBlockOn: null,
      gateReviewOn: null,
      minCommentConfidence: null,
      includeDefaults: null,
      skipDrafts: null,
      skipAuthors: [],
      lockedSettings: [],
    };
  }

  return {
    installationId: settings.installationId,
    gateBlockOn: (settings.gateBlockOn as any) ?? null,
    gateReviewOn: (settings.gateReviewOn as any) ?? null,
    minCommentConfidence: (settings.minCommentConfidence as any) ?? null,
    ...(settings.minBlockingConfidence !== undefined
      ? { minBlockingConfidence: (settings.minBlockingConfidence as any) ?? null }
      : {}),
    ...(settings.filterBlocking !== undefined
      ? { filterBlocking: settings.filterBlocking ?? null }
      : {}),
    includeDefaults: settings.includeDefaults,
    skipDrafts: settings.skipDrafts,
    skipAuthors: settings.skipAuthors,
    lockedSettings: settings.lockedSettings,
    ...(settings.monthlyTokenBudget !== undefined
      ? { monthlyTokenBudget: settings.monthlyTokenBudget ?? null }
      : {}),
    ...(settings.budgetExhaustedAction !== undefined
      ? { budgetExhaustedAction: parseBudgetExhaustedAction(settings.budgetExhaustedAction) }
      : {}),
    ...(settings.secretLivenessVerificationEnabled !== undefined
      ? {
          secretLivenessVerificationEnabled: Boolean(settings.secretLivenessVerificationEnabled),
          secretLivenessAcknowledgedBy: settings.secretLivenessAcknowledgedBy ?? null,
          secretLivenessAcknowledgedAt: settings.secretLivenessAcknowledgedAt
            ? settings.secretLivenessAcknowledgedAt.toISOString()
            : null,
          secretLivenessAcknowledgedText: settings.secretLivenessAcknowledgedText ?? null,
        }
      : {}),
  };
}

/**
 * Update installation settings baseline. Requires admin role and audits changes.
 */
export async function updateInstallationSettings(
  installationId: string = "default",
  data: Partial<InstallationSettingsDto>,
): Promise<{ ok: boolean; settings?: InstallationSettingsDto; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  const effectiveUser = await resolveUserWithOrgRole(session?.user);
  const orgRole = effectiveUser?.organizationRole?.toUpperCase();
  const hasOwnerOrAdminRole =
    orgRole === "OWNER" ||
    orgRole === "ADMIN" ||
    Boolean(
      effectiveUser?.roles?.some((r) => {
        const upper = r.toUpperCase();
        return upper === "OWNER" || upper === "ADMIN";
      }),
    );

  if (!userId || !hasOwnerOrAdminRole) {
    throw new Error("Unauthorized: Admin role required to modify installation settings");
  }

  assertCan(effectiveUser, null, "settings:edit");

  // Filter and sanitize lockedSettings
  const validLocked = (data.lockedSettings || []).filter((k) =>
    (LOCKABLE_SETTING_KEYS as readonly string[]).includes(k),
  );

  const cleanGateBlockOn =
    data.gateBlockOn !== undefined
      ? data.gateBlockOn
        ? parseGateLevel(data.gateBlockOn)
        : null
      : undefined;
  const cleanGateReviewOn =
    data.gateReviewOn !== undefined
      ? data.gateReviewOn
        ? parseGateLevel(data.gateReviewOn)
        : null
      : undefined;
  const cleanMinConfidence =
    data.minCommentConfidence !== undefined
      ? data.minCommentConfidence
        ? parseConfidence(data.minCommentConfidence)
        : null
      : undefined;
  const cleanMinBlockingConfidence =
    data.minBlockingConfidence !== undefined
      ? data.minBlockingConfidence
        ? parseConfidence(data.minBlockingConfidence)
        : null
      : undefined;
  const cleanFilterBlocking =
    data.filterBlocking !== undefined
      ? typeof data.filterBlocking === "boolean"
        ? data.filterBlocking
        : null
      : undefined;

  const cleanMonthlyBudget =
    data.monthlyTokenBudget !== undefined
      ? parseMonthlyTokenBudget(data.monthlyTokenBudget)
      : undefined;
  const cleanExhaustedAction =
    data.budgetExhaustedAction !== undefined
      ? parseBudgetExhaustedAction(data.budgetExhaustedAction)
      : undefined;

  const previous = await prisma.installationSettings.findUnique({
    where: { installationId },
  });

  const budgetIncreasedOrCleared =
    cleanMonthlyBudget !== undefined &&
    previous?.monthlyTokenBudget !== undefined &&
    (cleanMonthlyBudget === null ||
      (previous.monthlyTokenBudget !== null && cleanMonthlyBudget > previous.monthlyTokenBudget));

  const updated = await prisma.installationSettings.upsert({
    where: { installationId },
    update: {
      ...(cleanGateBlockOn !== undefined ? { gateBlockOn: cleanGateBlockOn } : {}),
      ...(cleanGateReviewOn !== undefined ? { gateReviewOn: cleanGateReviewOn } : {}),
      ...(cleanMinConfidence !== undefined ? { minCommentConfidence: cleanMinConfidence } : {}),
      ...(cleanMinBlockingConfidence !== undefined
        ? { minBlockingConfidence: cleanMinBlockingConfidence }
        : {}),
      ...(cleanFilterBlocking !== undefined ? { filterBlocking: cleanFilterBlocking } : {}),
      ...(data.includeDefaults !== undefined ? { includeDefaults: data.includeDefaults } : {}),
      ...(data.skipDrafts !== undefined ? { skipDrafts: data.skipDrafts } : {}),
      ...(data.skipAuthors !== undefined ? { skipAuthors: data.skipAuthors } : {}),
      ...(data.lockedSettings !== undefined ? { lockedSettings: validLocked } : {}),
      ...(cleanMonthlyBudget !== undefined ? { monthlyTokenBudget: cleanMonthlyBudget } : {}),
      ...(cleanExhaustedAction !== undefined
        ? { budgetExhaustedAction: cleanExhaustedAction }
        : {}),
      ...(budgetIncreasedOrCleared ? { budgetAlert80Month: null, budgetAlert100Month: null } : {}),
      updatedBy: userId,
    },
    create: {
      installationId,
      gateBlockOn: cleanGateBlockOn ?? null,
      gateReviewOn: cleanGateReviewOn ?? null,
      minCommentConfidence: cleanMinConfidence ?? null,
      ...(cleanMinBlockingConfidence !== undefined
        ? { minBlockingConfidence: cleanMinBlockingConfidence }
        : {}),
      ...(cleanFilterBlocking !== undefined ? { filterBlocking: cleanFilterBlocking } : {}),
      includeDefaults: data.includeDefaults ?? null,
      skipDrafts: data.skipDrafts ?? null,
      skipAuthors: data.skipAuthors ?? [],
      lockedSettings: validLocked,
      monthlyTokenBudget: cleanMonthlyBudget ?? null,
      budgetExhaustedAction: cleanExhaustedAction ?? "DETERMINISTIC_ONLY",
      updatedBy: userId,
    },
  });

  // Record audit log entry
  try {
    const budgetLimitChanged =
      (cleanMonthlyBudget !== undefined &&
        (previous?.monthlyTokenBudget ?? null) !== (updated.monthlyTokenBudget ?? null)) ||
      (cleanExhaustedAction !== undefined &&
        (previous?.budgetExhaustedAction ?? "DETERMINISTIC_ONLY") !==
          updated.budgetExhaustedAction);

    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: budgetLimitChanged
          ? "INSTALLATION_TOKEN_BUDGET_UPDATE"
          : "INSTALLATION_SETTINGS_UPDATE",
        resource: `installation:${installationId}`,
        metadata: {
          installationId,
          previous: previous
            ? {
                gateBlockOn: previous.gateBlockOn,
                gateReviewOn: previous.gateReviewOn,
                minCommentConfidence: previous.minCommentConfidence,
                ...(previous.minBlockingConfidence !== undefined
                  ? { minBlockingConfidence: previous.minBlockingConfidence }
                  : {}),
                ...(previous.filterBlocking !== undefined
                  ? { filterBlocking: previous.filterBlocking }
                  : {}),
                includeDefaults: previous.includeDefaults,
                skipDrafts: previous.skipDrafts,
                skipAuthors: previous.skipAuthors,
                lockedSettings: previous.lockedSettings,
                monthlyTokenBudget: previous.monthlyTokenBudget ?? null,
                budgetExhaustedAction: previous.budgetExhaustedAction ?? "DETERMINISTIC_ONLY",
              }
            : null,
          updated: {
            gateBlockOn: updated.gateBlockOn,
            gateReviewOn: updated.gateReviewOn,
            minCommentConfidence: updated.minCommentConfidence,
            ...(updated.minBlockingConfidence !== undefined
              ? { minBlockingConfidence: updated.minBlockingConfidence }
              : {}),
            ...(updated.filterBlocking !== undefined
              ? { filterBlocking: updated.filterBlocking }
              : {}),
            includeDefaults: updated.includeDefaults,
            skipDrafts: updated.skipDrafts,
            skipAuthors: updated.skipAuthors,
            lockedSettings: updated.lockedSettings,
            monthlyTokenBudget: updated.monthlyTokenBudget ?? null,
            budgetExhaustedAction: updated.budgetExhaustedAction,
          },
        },
      }),
    });
  } catch (err) {
    console.warn("[InstallationSettings] Non-blocking audit log failure:", err);
  }

  revalidatePath("/admin/settings");
  revalidatePath("/dashboard/settings");

  return {
    ok: true,
    settings: {
      installationId: updated.installationId,
      gateBlockOn: (updated.gateBlockOn as any) ?? null,
      gateReviewOn: (updated.gateReviewOn as any) ?? null,
      minCommentConfidence: (updated.minCommentConfidence as any) ?? null,
      ...(updated.minBlockingConfidence !== undefined
        ? { minBlockingConfidence: (updated.minBlockingConfidence as any) ?? null }
        : {}),
      ...(updated.filterBlocking !== undefined
        ? { filterBlocking: updated.filterBlocking ?? null }
        : {}),
      includeDefaults: updated.includeDefaults,
      skipDrafts: updated.skipDrafts,
      skipAuthors: updated.skipAuthors,
      lockedSettings: updated.lockedSettings,
      monthlyTokenBudget: updated.monthlyTokenBudget ?? null,
      budgetExhaustedAction: parseBudgetExhaustedAction(updated.budgetExhaustedAction),
      secretLivenessVerificationEnabled: Boolean(updated.secretLivenessVerificationEnabled),
      secretLivenessAcknowledgedBy: updated.secretLivenessAcknowledgedBy ?? null,
      secretLivenessAcknowledgedAt: updated.secretLivenessAcknowledgedAt
        ? updated.secretLivenessAcknowledgedAt.toISOString()
        : null,
      secretLivenessAcknowledgedText: updated.secretLivenessAcknowledgedText ?? null,
    },
  };
}

/**
 * Enables or disables opt-in read-only secret key liveness verification per installation (#3267).
 * Enabling requires explicit operator acknowledgement and writes an AuditLog entry.
 */
export async function updateSecretLivenessVerification(params: {
  installationId?: string;
  enabled: boolean;
  acknowledgementText?: string | null;
}): Promise<{ ok: boolean; settings?: InstallationSettingsDto; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  const effectiveUser = await resolveUserWithOrgRole(session?.user);
  const orgRole = effectiveUser?.organizationRole?.toUpperCase();
  const hasOwnerOrAdminRole =
    orgRole === "OWNER" ||
    orgRole === "ADMIN" ||
    Boolean(
      effectiveUser?.roles?.some((r) => {
        const upper = r.toUpperCase();
        return upper === "OWNER" || upper === "ADMIN";
      }),
    );

  if (!userId || !hasOwnerOrAdminRole) {
    throw new Error("Unauthorized: Admin role required to update secret liveness verification");
  }

  assertCan(effectiveUser, null, "settings:edit");

  const installationId = (params.installationId ?? "default").trim() || "default";
  let ackText: string | null = null;
  if (params.enabled) {
    try {
      ackText = validateLivenessAcknowledgement(params.acknowledgementText);
    } catch (err) {
      if (err instanceof SecretLivenessAcknowledgementError) {
        return { ok: false, error: err.message };
      }
      throw err;
    }
  }

  const now = new Date();
  const updated = await prisma.installationSettings.upsert({
    where: { installationId },
    update: {
      secretLivenessVerificationEnabled: params.enabled,
      ...(params.enabled
        ? {
            secretLivenessAcknowledgedBy: userId,
            secretLivenessAcknowledgedAt: now,
            secretLivenessAcknowledgedText: ackText,
          }
        : {}),
      updatedBy: userId,
    },
    create: {
      installationId,
      secretLivenessVerificationEnabled: params.enabled,
      secretLivenessAcknowledgedBy: params.enabled ? userId : null,
      secretLivenessAcknowledgedAt: params.enabled ? now : null,
      secretLivenessAcknowledgedText: params.enabled ? ackText : null,
      updatedBy: userId,
    },
  });

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "INSTALLATION_LIVENESS_VERIFICATION_UPDATED",
        resource: `installation:${installationId}`,
        decision: params.enabled ? "ENABLED" : "DISABLED",
        metadata: {
          installationId,
          enabled: params.enabled,
          acknowledged: Boolean(updated.secretLivenessAcknowledgedAt),
        },
      }),
    });
  } catch (err) {
    console.warn("[InstallationSettings] Non-blocking audit log failure:", err);
  }

  revalidatePath("/admin/settings");
  revalidatePath("/dashboard/settings");

  return {
    ok: true,
    settings: {
      installationId: updated.installationId,
      gateBlockOn: (updated.gateBlockOn as any) ?? null,
      gateReviewOn: (updated.gateReviewOn as any) ?? null,
      minCommentConfidence: (updated.minCommentConfidence as any) ?? null,
      includeDefaults: updated.includeDefaults,
      skipDrafts: updated.skipDrafts,
      skipAuthors: updated.skipAuthors,
      lockedSettings: updated.lockedSettings,
      monthlyTokenBudget: updated.monthlyTokenBudget ?? null,
      budgetExhaustedAction: parseBudgetExhaustedAction(updated.budgetExhaustedAction),
      secretLivenessVerificationEnabled: Boolean(updated.secretLivenessVerificationEnabled),
      secretLivenessAcknowledgedBy: updated.secretLivenessAcknowledgedBy ?? null,
      secretLivenessAcknowledgedAt: updated.secretLivenessAcknowledgedAt
        ? updated.secretLivenessAcknowledgedAt.toISOString()
        : null,
      secretLivenessAcknowledgedText: updated.secretLivenessAcknowledgedText ?? null,
    },
  };
}

/**
 * Resolves effective settings for a repository given its repository-level GateConfig.
 */
export async function getRepositoryEffectiveSettings(
  repoConfig?: any,
  installationId: string = "default",
): Promise<EffectiveResolvedSettings> {
  const installationSettings = await getInstallationSettings(installationId);
  return resolveEffectiveSettings(repoConfig, installationSettings);
}
