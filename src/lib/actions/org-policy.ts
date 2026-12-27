"use server";

import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { revalidatePath } from "next/cache";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { invalidatePolicyCache } from "@/lib/policies/policy-cache";
import { normalizePresetIds } from "@/lib/policies/presets";
import { parseConfidence } from "@/lib/confidence";
import { parseGateLevel } from "@/lib/scanner/gate-config";
import { normalizeSeverity, toStoredSeverity, type StoredSeverity } from "@/lib/severity";
import type { PolicyEnforcementMode } from "@/lib/policies/enforcement-mode";
import {
  buildRepositoryOverrideInput,
  findOrganizationPolicySetForUser,
  loadPolicyTemplatesSafe,
  loadRepositoryOverrideSafe,
} from "@/lib/policies/org-inheritance-service";
import {
  isOrgPolicySettingKey,
  resolveEffectiveRepositoryPolicy,
  validateRepositoryPolicyOverridePatch,
  type EffectiveRepositoryPolicy,
  type LockedOverrideAttempt,
  type OrganizationPolicyRuleInput,
  type OrgPolicySettingKey,
  type PolicyTemplateBaselineInput,
  type RepositoryOverridePatchInput,
} from "@/lib/policies/org-inheritance";

export interface OrganizationPolicySetDto {
  id: string | null;
  organizationSlug: string;
  name: string;
  gateBlockOn: string | null;
  gateReviewOn: string | null;
  minCommentConfidence: string | null;
  minBlockingConfidence: string | null;
  filterBlocking: boolean | null;
  includeDefaults: boolean | null;
  skipDrafts: boolean | null;
  requestChangesOnCritical: boolean | null;
  commitEmailCheckEnabled: boolean | null;
  enabledPresets: string[];
  lockedSettings: OrgPolicySettingKey[];
  lockedPolicyIds: string[];
  ruleDefaults: OrganizationPolicyRuleInput[];
  templates: PolicyTemplateBaselineInput[];
  updatedAt: string | null;
}

export interface RepositoryEffectivePolicyPayload {
  repository: {
    id: string;
    fullName: string;
    owner: string;
  };
  effectivePolicy: EffectiveRepositoryPolicy;
}

export { findOrganizationPolicySetForUser };

/**
 * Loads Organization Default Policy Set configuration for the signed-in user (#3277).
 */
export async function getOrganizationPolicySet(
  organizationSlug: string = "default",
): Promise<OrganizationPolicySetDto | null> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) return null;

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:read")) {
    return null;
  }

  const slug = organizationSlug.trim() || "default";
  const [orgSet, templates] = await Promise.all([
    findOrganizationPolicySetForUser(userId, slug),
    loadPolicyTemplatesSafe(),
  ]);

  const lockedSettings = (orgSet?.lockedSettings ?? []).filter(isOrgPolicySettingKey);
  const ruleDefaults = orgSet?.ruleDefaults ?? [];
  const lockedPolicyIds = Array.from(
    new Set([
      ...(orgSet?.lockedPolicyIds ?? []),
      ...ruleDefaults.filter((r) => r.isLocked).map((r) => r.policyTemplateId),
    ]),
  );

  return {
    id: orgSet?.id ?? null,
    organizationSlug: orgSet?.organizationSlug ?? slug,
    name: orgSet?.name ?? "Organization Default Policy Set",
    gateBlockOn: orgSet?.gateBlockOn ?? null,
    gateReviewOn: orgSet?.gateReviewOn ?? null,
    minCommentConfidence: orgSet?.minCommentConfidence ?? null,
    minBlockingConfidence: orgSet?.minBlockingConfidence ?? null,
    filterBlocking: orgSet?.filterBlocking ?? null,
    includeDefaults: orgSet?.includeDefaults ?? null,
    skipDrafts: orgSet?.skipDrafts ?? null,
    requestChangesOnCritical: orgSet?.requestChangesOnCritical ?? null,
    commitEmailCheckEnabled: orgSet?.commitEmailCheckEnabled ?? null,
    enabledPresets: orgSet?.enabledPresets ?? [],
    lockedSettings,
    lockedPolicyIds,
    ruleDefaults,
    templates,
    updatedAt: orgSet?.updatedAt ? new Date(orgSet.updatedAt).toISOString() : null,
  };
}

export interface UpsertOrganizationPolicySetInput {
  organizationSlug?: string;
  name?: string;
  gateBlockOn?: string | null;
  gateReviewOn?: string | null;
  minCommentConfidence?: string | null;
  minBlockingConfidence?: string | null;
  filterBlocking?: boolean | null;
  includeDefaults?: boolean | null;
  skipDrafts?: boolean | null;
  requestChangesOnCritical?: boolean | null;
  commitEmailCheckEnabled?: boolean | null;
  enabledPresets?: string[] | null;
  lockedSettings?: string[] | null;
  lockedPolicyIds?: string[] | null;
  ruleDefaults?: Array<{
    policyTemplateId: string;
    isActive: boolean;
    severityOverride?: StoredSeverity | null;
    enforcementMode?: PolicyEnforcementMode | null;
    isLocked?: boolean;
  }>;
}

/**
 * Updates the organization default policy set and locks. Applies immediately to all
 * inheriting repositories without redeploys, invalidates caches, and writes an AuditLog entry.
 */
export async function upsertOrganizationPolicySet(
  input: UpsertOrganizationPolicySetInput,
): Promise<{ ok: boolean; policySet?: OrganizationPolicySetDto; error?: string }> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    return { ok: false, error: "Unauthorized" };
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:edit") || !can(effectiveUser, null, "settings:edit")) {
    return {
      ok: false,
      error: "Forbidden: Admin or Owner role required to modify organization default policies.",
    };
  }

  const slug = input.organizationSlug?.trim() || "default";
  const previous = await findOrganizationPolicySetForUser(userId, slug);

  const lockedSettings =
    input.lockedSettings !== undefined
      ? (input.lockedSettings ?? []).filter(isOrgPolicySettingKey)
      : (previous?.lockedSettings ?? []).filter(isOrgPolicySettingKey);

  const lockedPolicyIdsSet = new Set<string>(
    input.lockedPolicyIds !== undefined
      ? (input.lockedPolicyIds ?? []).map((id) => String(id).trim()).filter(Boolean)
      : (previous?.lockedPolicyIds ?? []),
  );

  if (Array.isArray(input.ruleDefaults)) {
    for (const rule of input.ruleDefaults) {
      if (rule.isLocked) {
        lockedPolicyIdsSet.add(rule.policyTemplateId);
      } else if (input.lockedPolicyIds === undefined) {
        lockedPolicyIdsSet.delete(rule.policyTemplateId);
      }
    }
  }

  const normalizedData = {
    name: input.name?.trim() || previous?.name || "Organization Default Policy Set",
    gateBlockOn:
      input.gateBlockOn !== undefined
        ? input.gateBlockOn
          ? parseGateLevel(input.gateBlockOn)
          : null
        : (previous?.gateBlockOn ?? null),
    gateReviewOn:
      input.gateReviewOn !== undefined
        ? input.gateReviewOn
          ? parseGateLevel(input.gateReviewOn)
          : null
        : (previous?.gateReviewOn ?? null),
    minCommentConfidence:
      input.minCommentConfidence !== undefined
        ? input.minCommentConfidence
          ? parseConfidence(input.minCommentConfidence)
          : null
        : (previous?.minCommentConfidence ?? null),
    minBlockingConfidence:
      input.minBlockingConfidence !== undefined
        ? input.minBlockingConfidence
          ? parseConfidence(input.minBlockingConfidence)
          : null
        : (previous?.minBlockingConfidence ?? null),
    filterBlocking:
      input.filterBlocking !== undefined
        ? typeof input.filterBlocking === "boolean"
          ? input.filterBlocking
          : null
        : (previous?.filterBlocking ?? null),
    includeDefaults:
      input.includeDefaults !== undefined
        ? typeof input.includeDefaults === "boolean"
          ? input.includeDefaults
          : null
        : (previous?.includeDefaults ?? null),
    skipDrafts:
      input.skipDrafts !== undefined
        ? typeof input.skipDrafts === "boolean"
          ? input.skipDrafts
          : null
        : (previous?.skipDrafts ?? null),
    requestChangesOnCritical:
      input.requestChangesOnCritical !== undefined
        ? typeof input.requestChangesOnCritical === "boolean"
          ? input.requestChangesOnCritical
          : null
        : (previous?.requestChangesOnCritical ?? null),
    commitEmailCheckEnabled:
      input.commitEmailCheckEnabled !== undefined
        ? typeof input.commitEmailCheckEnabled === "boolean"
          ? input.commitEmailCheckEnabled
          : null
        : (previous?.commitEmailCheckEnabled ?? null),
    enabledPresets:
      input.enabledPresets !== undefined
        ? normalizePresetIds(input.enabledPresets ?? [])
        : (previous?.enabledPresets ?? []),
    lockedSettings,
    lockedPolicyIds: Array.from(lockedPolicyIdsSet),
    updatedBy: userId,
  };

  const saved = await (prisma as any).organizationPolicySet.upsert({
    where: {
      userId_organizationSlug: {
        userId,
        organizationSlug: slug,
      },
    },
    update: normalizedData,
    create: {
      userId,
      organizationSlug: slug,
      ...normalizedData,
    },
  });

  if (Array.isArray(input.ruleDefaults) && (prisma as any).organizationPolicyRule?.upsert) {
    for (const rule of input.ruleDefaults) {
      const severityOverride = rule.severityOverride
        ? toStoredSeverity(normalizeSeverity(rule.severityOverride))
        : null;
      const isLocked = Boolean(rule.isLocked || lockedPolicyIdsSet.has(rule.policyTemplateId));
      await (prisma as any).organizationPolicyRule.upsert({
        where: {
          policySetId_policyTemplateId: {
            policySetId: saved.id,
            policyTemplateId: rule.policyTemplateId,
          },
        },
        update: {
          isActive: Boolean(rule.isActive),
          severityOverride,
          enforcementMode: rule.enforcementMode ?? null,
          isLocked,
        },
        create: {
          policySetId: saved.id,
          policyTemplateId: rule.policyTemplateId,
          isActive: Boolean(rule.isActive),
          severityOverride,
          enforcementMode: rule.enforcementMode ?? null,
          isLocked,
        },
      });
    }
  }

  try {
    await invalidatePolicyCache(userId);
  } catch {
    // Non-fatal
  }

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "ORGANIZATION_POLICY_SET_UPDATE",
        resource: `organization:${slug}`,
        metadata: {
          organizationSlug: slug,
          policySetId: saved.id,
          previous: previous
            ? {
                gateBlockOn: previous.gateBlockOn ?? null,
                gateReviewOn: previous.gateReviewOn ?? null,
                minCommentConfidence: previous.minCommentConfidence ?? null,
                minBlockingConfidence: previous.minBlockingConfidence ?? null,
                filterBlocking: previous.filterBlocking ?? null,
                includeDefaults: previous.includeDefaults ?? null,
                skipDrafts: previous.skipDrafts ?? null,
                requestChangesOnCritical: previous.requestChangesOnCritical ?? null,
                commitEmailCheckEnabled: previous.commitEmailCheckEnabled ?? null,
                enabledPresets: previous.enabledPresets ?? [],
                lockedSettings: previous.lockedSettings ?? [],
                lockedPolicyIds: previous.lockedPolicyIds ?? [],
              }
            : null,
          updated: normalizedData,
        },
      }),
    });
  } catch (err) {
    console.warn("[OrgPolicy] Audit log recording failed for org policy update:", err);
  }

  try {
    revalidatePath("/dashboard/policies");
    revalidatePath("/dashboard/repositories");
    revalidatePath("/dashboard/settings");
  } catch {
    // Safe outside Next.js request context (e.g. unit tests)
  }

  const latest = await getOrganizationPolicySet(slug);
  return { ok: true, policySet: latest ?? undefined };
}

/**
 * Resolves the effective policy configuration for a user's repository (#3277).
 */
export async function getRepositoryEffectivePolicyForUser(
  userId: string,
  repositoryId: string,
): Promise<RepositoryEffectivePolicyPayload | null> {
  if (!userId || !repositoryId) return null;

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId, isActive: true },
    select: {
      id: true,
      fullName: true,
      owner: true,
      userId: true,
      skipDrafts: true,
      requestChangesOnCritical: true,
      commitEmailCheckEnabled: true,
      enabledPresets: true,
    },
  });

  if (!repo) return null;

  const [orgSet, overrideRow, templates] = await Promise.all([
    findOrganizationPolicySetForUser(repo.userId, repo.owner),
    loadRepositoryOverrideSafe(repo.id),
    loadPolicyTemplatesSafe(),
  ]);

  const effectivePolicy = resolveEffectiveRepositoryPolicy({
    organizationPolicySet: orgSet,
    repositoryOverride: buildRepositoryOverrideInput(repo, overrideRow),
    policyTemplates: templates,
  });

  return {
    repository: {
      id: repo.id,
      fullName: repo.fullName,
      owner: repo.owner,
    },
    effectivePolicy,
  };
}

/**
 * Checks whether proposed repository settings collide with locked organization defaults.
 * When blocked, logs a `REPOSITORY_LOCKED_POLICY_OVERRIDE_BLOCKED` audit entry and
 * returns the reported violations.
 */
export async function enforceOrganizationLocksForRepositoryUpdate(input: {
  userId: string;
  repository: {
    id: string;
    fullName: string;
    owner?: string | null;
    userId?: string;
    skipDrafts?: boolean | null;
    requestChangesOnCritical?: boolean | null;
    commitEmailCheckEnabled?: boolean | null;
    enabledPresets?: string[] | null;
  };
  patch: RepositoryOverridePatchInput;
}): Promise<{
  allowed: boolean;
  blockedAttempts: LockedOverrideAttempt[];
  error?: string;
}> {
  const ownerId = input.repository.userId ?? input.userId;
  const [orgSet, overrideRow, templates] = await Promise.all([
    findOrganizationPolicySetForUser(ownerId, input.repository.owner),
    loadRepositoryOverrideSafe(input.repository.id),
    loadPolicyTemplatesSafe(),
  ]);

  const validation = validateRepositoryPolicyOverridePatch({
    organizationPolicySet: orgSet,
    existingRepositoryOverride: buildRepositoryOverrideInput(input.repository, overrideRow),
    policyTemplates: templates,
    patch: input.patch,
  });

  if (!validation.allowed) {
    try {
      await prisma.auditLog.create({
        data: sanitizeAuditLogInput({
          userId: input.userId,
          action: "REPOSITORY_LOCKED_POLICY_OVERRIDE_BLOCKED",
          resource: `repository:${input.repository.fullName}`,
          metadata: {
            repositoryId: input.repository.id,
            organizationSlug: orgSet?.organizationSlug ?? "default",
            blockedAttempts: validation.blockedAttempts,
          },
        }),
      });
    } catch (err) {
      console.warn("[OrgPolicy] Failed to audit blocked locked override attempt:", err);
    }

    return {
      allowed: false,
      blockedAttempts: validation.blockedAttempts,
      error: validation.blockedAttempts.map((a) => a.message).join(" "),
    };
  }

  return {
    allowed: true,
    blockedAttempts: [],
  };
}

/**
 * Updates unlocked repository-level policy overrides, rejects and audits attempts to
 * modify locked organization settings, and audits every applied override (#3277).
 */
export async function updateRepositoryEffectivePolicyOverrides(
  repositoryId: string,
  patch: RepositoryOverridePatchInput,
  options?: { userId?: string },
): Promise<{
  ok: boolean;
  status: number;
  effectivePolicy?: EffectiveRepositoryPolicy;
  blockedAttempts?: LockedOverrideAttempt[];
  error?: string;
}> {
  let userId = options?.userId ?? null;
  let effectiveUser: any = null;
  if (!userId) {
    const session = await auth();
    userId = session?.user?.id ?? null;
    if (!userId) {
      return { ok: false, status: 401, error: "Unauthorized" };
    }
    effectiveUser = await resolveUserWithOrgRole(session?.user);
    if (!can(effectiveUser, null, "settings:edit") && !can(effectiveUser, null, "policies:edit")) {
      return {
        ok: false,
        status: 403,
        error: "Forbidden: Permission required to edit repository policy overrides.",
      };
    }
  }

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId, isActive: true },
    select: {
      id: true,
      fullName: true,
      owner: true,
      userId: true,
      skipDrafts: true,
      requestChangesOnCritical: true,
      commitEmailCheckEnabled: true,
      enabledPresets: true,
    },
  });

  if (!repo) {
    return { ok: false, status: 404, error: "Repository not found or unauthorized." };
  }

  const [orgSet, overrideRow, templates] = await Promise.all([
    findOrganizationPolicySetForUser(repo.userId, repo.owner),
    loadRepositoryOverrideSafe(repo.id),
    loadPolicyTemplatesSafe(),
  ]);

  const validation = validateRepositoryPolicyOverridePatch({
    organizationPolicySet: orgSet,
    existingRepositoryOverride: buildRepositoryOverrideInput(repo, overrideRow),
    policyTemplates: templates,
    patch,
  });

  if (!validation.allowed) {
    try {
      await prisma.auditLog.create({
        data: sanitizeAuditLogInput({
          userId,
          action: "REPOSITORY_LOCKED_POLICY_OVERRIDE_BLOCKED",
          resource: `repository:${repo.fullName}`,
          metadata: {
            repositoryId: repo.id,
            organizationSlug: orgSet?.organizationSlug ?? "default",
            blockedAttempts: validation.blockedAttempts,
          },
        }),
      });
    } catch (err) {
      console.warn("[OrgPolicy] Failed to audit blocked locked override:", err);
    }

    return {
      ok: false,
      status: 409,
      error: validation.blockedAttempts.map((a) => a.message).join(" "),
      blockedAttempts: validation.blockedAttempts,
    };
  }

  if (patch.settings && (prisma as any).repositoryPolicyOverride?.upsert) {
    const s = patch.settings;
    const settingsData: Record<string, unknown> = { updatedBy: userId };

    if ("gateBlockOn" in s) {
      settingsData.gateBlockOn = s.gateBlockOn ? parseGateLevel(s.gateBlockOn) : null;
    }
    if ("gateReviewOn" in s) {
      settingsData.gateReviewOn = s.gateReviewOn ? parseGateLevel(s.gateReviewOn) : null;
    }
    if ("minCommentConfidence" in s) {
      settingsData.minCommentConfidence = s.minCommentConfidence
        ? parseConfidence(s.minCommentConfidence)
        : null;
    }
    if ("minBlockingConfidence" in s) {
      settingsData.minBlockingConfidence = s.minBlockingConfidence
        ? parseConfidence(s.minBlockingConfidence)
        : null;
    }
    if ("filterBlocking" in s) {
      settingsData.filterBlocking = typeof s.filterBlocking === "boolean" ? s.filterBlocking : null;
    }
    if ("includeDefaults" in s) {
      settingsData.includeDefaults =
        typeof s.includeDefaults === "boolean" ? s.includeDefaults : null;
    }
    if ("skipDrafts" in s) {
      settingsData.skipDrafts = typeof s.skipDrafts === "boolean" ? s.skipDrafts : null;
    }
    if ("requestChangesOnCritical" in s) {
      settingsData.requestChangesOnCritical =
        typeof s.requestChangesOnCritical === "boolean" ? s.requestChangesOnCritical : null;
    }
    if ("commitEmailCheckEnabled" in s) {
      settingsData.commitEmailCheckEnabled =
        typeof s.commitEmailCheckEnabled === "boolean" ? s.commitEmailCheckEnabled : null;
    }
    if ("enabledPresets" in s) {
      if (s.enabledPresets === null) {
        settingsData.enabledPresets = [];
        settingsData.hasPresetsOverride = false;
      } else {
        settingsData.enabledPresets = normalizePresetIds(s.enabledPresets ?? []);
        settingsData.hasPresetsOverride = true;
      }
    }

    await (prisma as any).repositoryPolicyOverride.upsert({
      where: { repositoryId: repo.id },
      update: settingsData,
      create: {
        repositoryId: repo.id,
        ...settingsData,
      },
    });

    // Keep legacy Repository columns synchronized when overridden or cleared
    const legacyRepoUpdate: Record<string, unknown> = {};
    if ("skipDrafts" in s) {
      legacyRepoUpdate.skipDrafts = typeof s.skipDrafts === "boolean" ? s.skipDrafts : null;
    }
    if ("requestChangesOnCritical" in s) {
      legacyRepoUpdate.requestChangesOnCritical = Boolean(s.requestChangesOnCritical);
    }
    if ("commitEmailCheckEnabled" in s) {
      legacyRepoUpdate.commitEmailCheckEnabled = Boolean(s.commitEmailCheckEnabled);
    }
    if ("enabledPresets" in s) {
      legacyRepoUpdate.enabledPresets =
        s.enabledPresets === null ? [] : normalizePresetIds(s.enabledPresets ?? []);
    }
    if (Object.keys(legacyRepoUpdate).length > 0 && (prisma as any).repository?.update) {
      await (prisma as any).repository.update({
        where: { id: repo.id },
        data: legacyRepoUpdate,
      });
    }
  }

  if (Array.isArray(patch.rules)) {
    const ruleModel = (prisma as any).repositoryPolicyRuleOverride;
    for (const rulePatch of patch.rules) {
      if (rulePatch.reset) {
        if (typeof ruleModel?.deleteMany === "function") {
          await ruleModel.deleteMany({
            where: {
              repositoryId: repo.id,
              policyTemplateId: rulePatch.policyTemplateId,
            },
          });
        }
        continue;
      }
      if (typeof ruleModel?.upsert === "function") {
        const severityOverride = rulePatch.severityOverride
          ? toStoredSeverity(normalizeSeverity(rulePatch.severityOverride))
          : null;
        await ruleModel.upsert({
          where: {
            repositoryId_policyTemplateId: {
              repositoryId: repo.id,
              policyTemplateId: rulePatch.policyTemplateId,
            },
          },
          update: {
            isActive: typeof rulePatch.isActive === "boolean" ? rulePatch.isActive : null,
            severityOverride,
            enforcementMode: rulePatch.enforcementMode ?? null,
            updatedBy: userId,
          },
          create: {
            repositoryId: repo.id,
            policyTemplateId: rulePatch.policyTemplateId,
            isActive: typeof rulePatch.isActive === "boolean" ? rulePatch.isActive : null,
            severityOverride,
            enforcementMode: rulePatch.enforcementMode ?? null,
            updatedBy: userId,
          },
        });
      }
    }
  }

  if (validation.changedSettings.length > 0 || validation.changedRules.length > 0) {
    try {
      await prisma.auditLog.create({
        data: sanitizeAuditLogInput({
          userId,
          action: "REPOSITORY_POLICY_OVERRIDE_UPDATE",
          resource: `repository:${repo.fullName}`,
          metadata: {
            repositoryId: repo.id,
            organizationSlug: orgSet?.organizationSlug ?? "default",
            changedSettings: validation.changedSettings,
            changedRules: validation.changedRules,
          },
        }),
      });
    } catch (err) {
      console.warn("[OrgPolicy] Audit log recording failed for repo override update:", err);
    }
  }

  try {
    await invalidatePolicyCache(repo.userId);
  } catch {
    // Non-fatal
  }

  try {
    revalidatePath(`/dashboard/repositories/${repo.id}`);
    revalidatePath("/dashboard/settings");
  } catch {
    // Safe outside Next.js request context
  }

  const updated = await getRepositoryEffectivePolicyForUser(userId, repo.id);
  return {
    ok: true,
    status: 200,
    effectivePolicy: updated?.effectivePolicy,
    blockedAttempts: [],
  };
}

/**
 * Clears all repository-specific overrides so every setting inherits from the
 * organization policy set (or system default) and records an audit entry.
 */
export async function resetRepositoryPolicyOverrides(
  repositoryId: string,
  options?: { userId?: string },
): Promise<{
  ok: boolean;
  status: number;
  effectivePolicy?: EffectiveRepositoryPolicy;
  error?: string;
}> {
  let userId = options?.userId ?? null;
  if (!userId) {
    const session = await auth();
    userId = session?.user?.id ?? null;
    if (!userId) {
      return { ok: false, status: 401, error: "Unauthorized" };
    }
    const effectiveUser = await resolveUserWithOrgRole(session?.user);
    if (!can(effectiveUser, null, "settings:edit") && !can(effectiveUser, null, "policies:edit")) {
      return {
        ok: false,
        status: 403,
        error: "Forbidden: Permission required to reset repository policy overrides.",
      };
    }
  }

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId, isActive: true },
    select: {
      id: true,
      fullName: true,
      owner: true,
      userId: true,
    },
  });

  if (!repo) {
    return { ok: false, status: 404, error: "Repository not found or unauthorized." };
  }

  if (typeof (prisma as any)?.repositoryPolicyOverride?.deleteMany === "function") {
    await (prisma as any).repositoryPolicyOverride.deleteMany({
      where: { repositoryId: repo.id },
    });
  }
  if (typeof (prisma as any)?.repositoryPolicyRuleOverride?.deleteMany === "function") {
    await (prisma as any).repositoryPolicyRuleOverride.deleteMany({
      where: { repositoryId: repo.id },
    });
  }
  if (typeof (prisma as any)?.repository?.update === "function") {
    await (prisma as any).repository.update({
      where: { id: repo.id },
      data: {
        skipDrafts: null,
        requestChangesOnCritical: false,
        commitEmailCheckEnabled: false,
        enabledPresets: [],
      },
    });
  }

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "REPOSITORY_POLICY_OVERRIDE_RESET",
        resource: `repository:${repo.fullName}`,
        metadata: {
          repositoryId: repo.id,
        },
      }),
    });
  } catch (err) {
    console.warn("[OrgPolicy] Audit log recording failed for repo override reset:", err);
  }

  try {
    await invalidatePolicyCache(repo.userId);
  } catch {
    // Non-fatal
  }

  try {
    revalidatePath(`/dashboard/repositories/${repo.id}`);
    revalidatePath("/dashboard/settings");
  } catch {
    // Safe outside Next.js request context
  }

  const updated = await getRepositoryEffectivePolicyForUser(userId, repo.id);
  return {
    ok: true,
    status: 200,
    effectivePolicy: updated?.effectivePolicy,
  };
}
