import prisma from "@/lib/prisma";
import {
  resolveEffectiveRepositoryPolicy,
  type EffectiveRepositoryPolicy,
  type OrganizationPolicySetInput,
  type PolicyTemplateBaselineInput,
  type RepositoryPolicyOverrideInput,
} from "./org-inheritance";

function mapOrgSetRecordToInput(record: any): OrganizationPolicySetInput | null {
  if (!record) return null;
  return {
    id: record.id,
    organizationSlug: record.organizationSlug ?? "default",
    name: record.name ?? "Organization Default Policy Set",
    gateBlockOn: record.gateBlockOn ?? null,
    gateReviewOn: record.gateReviewOn ?? null,
    minCommentConfidence: record.minCommentConfidence ?? null,
    minBlockingConfidence: record.minBlockingConfidence ?? null,
    filterBlocking: typeof record.filterBlocking === "boolean" ? record.filterBlocking : null,
    includeDefaults: typeof record.includeDefaults === "boolean" ? record.includeDefaults : null,
    skipDrafts: typeof record.skipDrafts === "boolean" ? record.skipDrafts : null,
    requestChangesOnCritical:
      typeof record.requestChangesOnCritical === "boolean" ? record.requestChangesOnCritical : null,
    commitEmailCheckEnabled:
      typeof record.commitEmailCheckEnabled === "boolean" ? record.commitEmailCheckEnabled : null,
    enabledPresets: Array.isArray(record.enabledPresets) ? record.enabledPresets : [],
    lockedSettings: Array.isArray(record.lockedSettings) ? record.lockedSettings : [],
    lockedPolicyIds: Array.isArray(record.lockedPolicyIds) ? record.lockedPolicyIds : [],
    ruleDefaults: Array.isArray(record.ruleDefaults)
      ? record.ruleDefaults.map((r: any) => ({
          policyTemplateId: r.policyTemplateId,
          isActive: Boolean(r.isActive),
          severityOverride: r.severityOverride ?? null,
          enforcementMode: r.enforcementMode ?? null,
          isLocked: Boolean(r.isLocked),
        }))
      : [],
    updatedAt: record.updatedAt ?? null,
  };
}

/**
 * Loads the OrganizationPolicySet for a given userId and optional repository owner slug.
 * Falls back cleanly to `"default"` if no owner-specific set is defined.
 */
export async function findOrganizationPolicySetForUser(
  userId: string,
  ownerSlug?: string | null,
): Promise<OrganizationPolicySetInput | null> {
  const model = (prisma as any)?.organizationPolicySet;
  if (!model?.findFirst) {
    return null;
  }

  const normalizedOwner = ownerSlug?.trim() || "default";

  try {
    if (normalizedOwner !== "default") {
      const ownerRecord = await model.findFirst({
        where: { userId, organizationSlug: normalizedOwner },
        include: { ruleDefaults: true },
      });
      if (ownerRecord) return mapOrgSetRecordToInput(ownerRecord);
    }

    const defaultRecord = await model.findFirst({
      where: { userId, organizationSlug: "default" },
      include: { ruleDefaults: true },
    });
    return mapOrgSetRecordToInput(defaultRecord);
  } catch {
    return null;
  }
}

export async function loadPolicyTemplatesSafe(): Promise<PolicyTemplateBaselineInput[]> {
  const findMany = (prisma as any)?.policyTemplate?.findMany;
  if (typeof findMany !== "function") return [];
  try {
    const rows = await findMany({
      orderBy: { createdAt: "desc" },
      select: {
        id: true,
        name: true,
        description: true,
        severity: true,
        action: true,
        enforcementMode: true,
        isDefault: true,
      },
    });
    return Array.isArray(rows) ? rows : [];
  } catch {
    return [];
  }
}

export async function loadRepositoryOverrideSafe(repositoryId: string): Promise<any | null> {
  const repoOverrideModel = (prisma as any)?.repositoryPolicyOverride;
  const ruleOverrideModel = (prisma as any)?.repositoryPolicyRuleOverride;

  let overrideRow: any = null;
  if (typeof repoOverrideModel?.findUnique === "function") {
    try {
      overrideRow = await repoOverrideModel.findUnique({
        where: { repositoryId },
      });
    } catch {
      overrideRow = null;
    }
  }

  let ruleOverrides: any[] = [];
  if (typeof ruleOverrideModel?.findMany === "function") {
    try {
      const rows = await ruleOverrideModel.findMany({
        where: { repositoryId },
      });
      if (Array.isArray(rows)) ruleOverrides = rows;
    } catch {
      ruleOverrides = [];
    }
  }

  if (!overrideRow && ruleOverrides.length === 0) return null;
  return {
    ...(overrideRow ?? {}),
    ruleOverrides,
  };
}

export function buildRepositoryOverrideInput(
  repo: {
    id: string;
    skipDrafts?: boolean | null;
    requestChangesOnCritical?: boolean | null;
    commitEmailCheckEnabled?: boolean | null;
    enabledPresets?: string[] | null;
  },
  overrideRow: any,
): RepositoryPolicyOverrideInput {
  const legacyPresets = Array.isArray(repo.enabledPresets) ? repo.enabledPresets : [];
  const hasPresetsOverride = Boolean(overrideRow?.hasPresetsOverride || legacyPresets.length > 0);

  return {
    repositoryId: repo.id,
    gateBlockOn: overrideRow?.gateBlockOn ?? null,
    gateReviewOn: overrideRow?.gateReviewOn ?? null,
    minCommentConfidence: overrideRow?.minCommentConfidence ?? null,
    minBlockingConfidence: overrideRow?.minBlockingConfidence ?? null,
    filterBlocking:
      typeof overrideRow?.filterBlocking === "boolean" ? overrideRow.filterBlocking : null,
    includeDefaults:
      typeof overrideRow?.includeDefaults === "boolean" ? overrideRow.includeDefaults : null,
    skipDrafts:
      typeof overrideRow?.skipDrafts === "boolean"
        ? overrideRow.skipDrafts
        : typeof repo.skipDrafts === "boolean"
          ? repo.skipDrafts
          : null,
    requestChangesOnCritical:
      typeof overrideRow?.requestChangesOnCritical === "boolean"
        ? overrideRow.requestChangesOnCritical
        : repo.requestChangesOnCritical === true
          ? true
          : null,
    commitEmailCheckEnabled:
      typeof overrideRow?.commitEmailCheckEnabled === "boolean"
        ? overrideRow.commitEmailCheckEnabled
        : repo.commitEmailCheckEnabled === true
          ? true
          : null,
    enabledPresets: overrideRow?.hasPresetsOverride
      ? (overrideRow.enabledPresets ?? [])
      : legacyPresets,
    hasPresetsOverride,
    ruleOverrides: Array.isArray(overrideRow?.ruleOverrides)
      ? overrideRow.ruleOverrides.map((r: any) => ({
          policyTemplateId: r.policyTemplateId,
          isActive: typeof r.isActive === "boolean" ? r.isActive : null,
          severityOverride: r.severityOverride ?? null,
          enforcementMode: r.enforcementMode ?? null,
        }))
      : [],
    updatedAt: overrideRow?.updatedAt ?? null,
  };
}

export async function resolveRuntimeEffectivePolicyForRepo(input: {
  userId?: string | null;
  repositoryId?: string | null;
  ownerSlug?: string | null;
  repoConfig?: {
    blockOn?: string;
    reviewOn?: string;
    minCommentConfidence?: string;
    minBlockingConfidence?: string;
    filterBlocking?: boolean;
    includeDefaults?: boolean;
    skipDrafts?: boolean;
    requestChangesOnCritical?: boolean;
    commitEmailCheckEnabled?: boolean;
    presets?: string[] | Record<string, boolean>;
  } | null;
  repoColumns?: {
    skipDrafts?: boolean | null;
    requestChangesOnCritical?: boolean | null;
    commitEmailCheckEnabled?: boolean | null;
    enabledPresets?: string[] | null;
  } | null;
}): Promise<EffectiveRepositoryPolicy | null> {
  if (!input.userId) return null;

  try {
    const [orgSet, overrideRow, templates] = await Promise.all([
      findOrganizationPolicySetForUser(input.userId, input.ownerSlug),
      input.repositoryId ? loadRepositoryOverrideSafe(input.repositoryId) : Promise.resolve(null),
      loadPolicyTemplatesSafe(),
    ]);

    if (!orgSet && !overrideRow) {
      return null;
    }

    const configPresets: string[] | undefined = Array.isArray(input.repoConfig?.presets)
      ? input.repoConfig.presets
      : input.repoConfig?.presets && typeof input.repoConfig.presets === "object"
        ? Object.entries(input.repoConfig.presets)
            .filter(([, enabled]) => enabled === true)
            .map(([id]) => id)
        : undefined;

    const repoCombined: RepositoryPolicyOverrideInput = {
      ...(input.repositoryId ? { repositoryId: input.repositoryId } : {}),
      gateBlockOn: input.repoConfig?.blockOn ?? overrideRow?.gateBlockOn ?? null,
      gateReviewOn: input.repoConfig?.reviewOn ?? overrideRow?.gateReviewOn ?? null,
      minCommentConfidence:
        input.repoConfig?.minCommentConfidence ?? overrideRow?.minCommentConfidence ?? null,
      minBlockingConfidence:
        input.repoConfig?.minBlockingConfidence ?? overrideRow?.minBlockingConfidence ?? null,
      filterBlocking:
        typeof input.repoConfig?.filterBlocking === "boolean"
          ? input.repoConfig.filterBlocking
          : (overrideRow?.filterBlocking ?? null),
      includeDefaults:
        typeof input.repoConfig?.includeDefaults === "boolean"
          ? input.repoConfig.includeDefaults
          : (overrideRow?.includeDefaults ?? null),
      skipDrafts:
        typeof input.repoConfig?.skipDrafts === "boolean"
          ? input.repoConfig.skipDrafts
          : typeof overrideRow?.skipDrafts === "boolean"
            ? overrideRow.skipDrafts
            : (input.repoColumns?.skipDrafts ?? null),
      requestChangesOnCritical:
        typeof input.repoConfig?.requestChangesOnCritical === "boolean"
          ? input.repoConfig.requestChangesOnCritical
          : typeof overrideRow?.requestChangesOnCritical === "boolean"
            ? overrideRow.requestChangesOnCritical
            : input.repoColumns?.requestChangesOnCritical === true
              ? true
              : null,
      commitEmailCheckEnabled:
        typeof input.repoConfig?.commitEmailCheckEnabled === "boolean"
          ? input.repoConfig.commitEmailCheckEnabled
          : typeof overrideRow?.commitEmailCheckEnabled === "boolean"
            ? overrideRow.commitEmailCheckEnabled
            : input.repoColumns?.commitEmailCheckEnabled === true
              ? true
              : null,
      enabledPresets:
        configPresets && configPresets.length > 0
          ? configPresets
          : overrideRow?.hasPresetsOverride
            ? (overrideRow.enabledPresets ?? [])
            : (input.repoColumns?.enabledPresets ?? []),
      hasPresetsOverride: Boolean(
        (configPresets && configPresets.length > 0) ||
        overrideRow?.hasPresetsOverride ||
        (input.repoColumns?.enabledPresets && input.repoColumns.enabledPresets.length > 0),
      ),
      ruleOverrides: Array.isArray(overrideRow?.ruleOverrides) ? overrideRow.ruleOverrides : [],
    };

    return resolveEffectiveRepositoryPolicy({
      organizationPolicySet: orgSet,
      repositoryOverride: repoCombined,
      policyTemplates: templates,
    });
  } catch {
    return null;
  }
}
