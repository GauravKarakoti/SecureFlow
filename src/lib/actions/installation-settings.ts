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
