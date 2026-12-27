/**
 * Organization Policy Inheritance, Precedence & Lock Enforcement (#3277).
 *
 * Resolves effective repository security configuration across three layers:
 *   1. "default"      (built-in system / template defaults, lowest precedence)
 *   2. "organization" (OrganizationPolicySet defaults, inherited dynamically)
 *   3. "repository"   (RepositoryPolicyOverride / .secureflow.json, highest precedence when unlocked)
 *
 * When a setting or policy rule is locked at the organization level, repository
 * overrides are blocked, reported via `blockedAttempts`, and prevented from
 * altering the effective configuration.
 */

import {
  DEFAULT_MIN_COMMENT_CONFIDENCE,
  parseConfidence,
  type ConfidenceLevel,
} from "@/lib/confidence";
import { normalizePresetIds } from "@/lib/policies/presets";
import {
  resolveEffectiveEnforcementMode,
  type PolicyEnforcementMode,
} from "@/lib/policies/enforcement-mode";
import { resolveEffectivePolicySeverity } from "@/lib/policies/severity-override";
import { DEFAULT_GATE_CONFIG, parseGateLevel, type GateLevel } from "@/lib/scanner/gate-config";
import { normalizeSeverity, type StoredSeverity } from "@/lib/severity";

export type PolicyOrigin = "organization" | "repository" | "default";

export const ORG_POLICY_SETTING_KEYS = [
  "gateBlockOn",
  "gateReviewOn",
  "minCommentConfidence",
  "minBlockingConfidence",
  "filterBlocking",
  "includeDefaults",
  "skipDrafts",
  "requestChangesOnCritical",
  "commitEmailCheckEnabled",
  "enabledPresets",
] as const;

export type OrgPolicySettingKey = (typeof ORG_POLICY_SETTING_KEYS)[number];

export interface OrgPolicySettingMeta {
  key: OrgPolicySettingKey;
  label: string;
  description: string;
  kind: "gateLevel" | "confidence" | "boolean" | "presets";
}

export const ORG_POLICY_SETTING_METADATA: Record<OrgPolicySettingKey, OrgPolicySettingMeta> = {
  gateBlockOn: {
    key: "gateBlockOn",
    label: "PR Block Severity Threshold",
    description: "Minimum finding severity required to block pull request merge.",
    kind: "gateLevel",
  },
  gateReviewOn: {
    key: "gateReviewOn",
    label: "PR Review Severity Threshold",
    description: "Minimum finding severity that marks a pull request check as requiring review.",
    kind: "gateLevel",
  },
  minCommentConfidence: {
    key: "minCommentConfidence",
    label: "Minimum Comment Confidence",
    description: "Minimum finding confidence posted as PR review comments.",
    kind: "confidence",
  },
  minBlockingConfidence: {
    key: "minBlockingConfidence",
    label: "Minimum Blocking Confidence",
    description: "Minimum finding confidence allowed to block PR merges.",
    kind: "confidence",
  },
  filterBlocking: {
    key: "filterBlocking",
    label: "Confidence-Filtered Blocking",
    description:
      "Filter out findings below minimum blocking confidence before computing PR block gates.",
    kind: "boolean",
  },
  includeDefaults: {
    key: "includeDefaults",
    label: "Default Ignore Patterns",
    description: "Apply built-in test, fixture, and generated-file ignore rules during scans.",
    kind: "boolean",
  },
  skipDrafts: {
    key: "skipDrafts",
    label: "Skip Draft Pull Requests",
    description: "Skip automatic scanning for pull requests marked as draft.",
    kind: "boolean",
  },
  requestChangesOnCritical: {
    key: "requestChangesOnCritical",
    label: "Request Changes on Critical Findings",
    description:
      "Automatically submit a GitHub REQUEST_CHANGES review when CRITICAL findings exist.",
    kind: "boolean",
  },
  commitEmailCheckEnabled: {
    key: "commitEmailCheckEnabled",
    label: "Enforce Verified Commit Email Policy",
    description: "Flag pull requests containing non-org or noreply commit author emails.",
    kind: "boolean",
  },
  enabledPresets: {
    key: "enabledPresets",
    label: "Compliance & Framework Presets",
    description: "Organization-approved compliance/framework rule packs enabled on scans.",
    kind: "presets",
  },
};

export interface OrgPolicySettingsValues {
  gateBlockOn: GateLevel;
  gateReviewOn: GateLevel;
  minCommentConfidence: ConfidenceLevel;
  minBlockingConfidence: ConfidenceLevel;
  filterBlocking: boolean;
  includeDefaults: boolean;
  skipDrafts: boolean;
  requestChangesOnCritical: boolean;
  commitEmailCheckEnabled: boolean;
  enabledPresets: string[];
}

export const SYSTEM_DEFAULT_POLICY_VALUES: OrgPolicySettingsValues = {
  gateBlockOn: DEFAULT_GATE_CONFIG.blockOn,
  gateReviewOn: DEFAULT_GATE_CONFIG.reviewOn,
  minCommentConfidence: DEFAULT_MIN_COMMENT_CONFIDENCE,
  minBlockingConfidence: DEFAULT_MIN_COMMENT_CONFIDENCE,
  filterBlocking: DEFAULT_GATE_CONFIG.filterBlocking ?? false,
  includeDefaults: true,
  skipDrafts: false,
  requestChangesOnCritical: false,
  commitEmailCheckEnabled: false,
  enabledPresets: [],
};

export interface OrganizationPolicyRuleInput {
  policyTemplateId: string;
  isActive: boolean;
  severityOverride?: string | null;
  enforcementMode?: PolicyEnforcementMode | null;
  isLocked?: boolean;
}

export interface OrganizationPolicySetInput {
  id?: string;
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
  ruleDefaults?: OrganizationPolicyRuleInput[] | null;
  updatedAt?: Date | string | null;
}

export interface RepositoryPolicyRuleOverrideInput {
  policyTemplateId: string;
  isActive?: boolean | null;
  severityOverride?: string | null;
  enforcementMode?: PolicyEnforcementMode | null;
}

export interface RepositoryPolicyOverrideInput {
  repositoryId?: string;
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
  hasPresetsOverride?: boolean;
  ruleOverrides?: RepositoryPolicyRuleOverrideInput[] | null;
  updatedAt?: Date | string | null;
}

export interface PolicyTemplateBaselineInput {
  id: string;
  name: string;
  description?: string;
  severity: string;
  action?: string;
  enforcementMode?: PolicyEnforcementMode | null;
  isDefault: boolean;
}

export interface EffectivePolicySetting<K extends OrgPolicySettingKey = OrgPolicySettingKey> {
  key: K;
  label: string;
  description: string;
  value: OrgPolicySettingsValues[K];
  origin: PolicyOrigin;
  isLocked: boolean;
  organizationValue: OrgPolicySettingsValues[K] | null;
  repositoryValue: OrgPolicySettingsValues[K] | null;
  defaultValue: OrgPolicySettingsValues[K];
}

export interface EffectivePolicyRule {
  policyTemplateId: string;
  name: string;
  description: string;
  isActive: boolean;
  severity: StoredSeverity;
  enforcementMode: PolicyEnforcementMode;
  origin: PolicyOrigin;
  isLocked: boolean;
  defaultState: {
    isActive: boolean;
    severity: StoredSeverity;
    enforcementMode: PolicyEnforcementMode;
  };
  organizationState: {
    isActive: boolean;
    severity: StoredSeverity;
    enforcementMode: PolicyEnforcementMode;
  } | null;
  repositoryState: {
    isActive: boolean | null;
    severityOverride: StoredSeverity | null;
    enforcementMode: PolicyEnforcementMode | null;
  } | null;
}

export interface LockedOverrideAttempt {
  target: "setting" | "policy";
  key: string;
  label: string;
  attemptedValue: unknown;
  enforcedValue: unknown;
  enforcedOrigin: PolicyOrigin;
  message: string;
}

export interface EffectiveRepositoryPolicy {
  organizationSlug: string;
  organizationPolicySetId: string | null;
  organizationPolicySetName: string;
  settings: { [K in OrgPolicySettingKey]: EffectivePolicySetting<K> };
  rules: EffectivePolicyRule[];
  lockedSettings: OrgPolicySettingKey[];
  lockedPolicyIds: string[];
  blockedAttempts: LockedOverrideAttempt[];
}

export function isOrgPolicySettingKey(key: string): key is OrgPolicySettingKey {
  return (ORG_POLICY_SETTING_KEYS as readonly string[]).includes(key);
}

function normalizeSettingCandidate<K extends OrgPolicySettingKey>(
  key: K,
  raw: unknown,
  options?: { treatEmptyPresetsAsSet?: boolean },
): OrgPolicySettingsValues[K] | null {
  if (raw === undefined || raw === null) return null;

  switch (key) {
    case "gateBlockOn":
    case "gateReviewOn": {
      if (typeof raw !== "string" || !raw.trim()) return null;
      return parseGateLevel(raw) as OrgPolicySettingsValues[K];
    }
    case "minCommentConfidence":
    case "minBlockingConfidence": {
      if (typeof raw !== "string" || !raw.trim()) return null;
      return parseConfidence(raw) as OrgPolicySettingsValues[K];
    }
    case "filterBlocking":
    case "includeDefaults":
    case "skipDrafts":
    case "requestChangesOnCritical":
    case "commitEmailCheckEnabled": {
      if (typeof raw !== "boolean") return null;
      return raw as OrgPolicySettingsValues[K];
    }
    case "enabledPresets": {
      if (!Array.isArray(raw)) return null;
      const normalized = normalizePresetIds(raw.map((item) => String(item)));
      if (!options?.treatEmptyPresetsAsSet && normalized.length === 0) {
        return null;
      }
      return normalized as OrgPolicySettingsValues[K];
    }
  }
}

export function areSettingValuesEqual<K extends OrgPolicySettingKey>(
  key: K,
  a: OrgPolicySettingsValues[K] | null | undefined,
  b: OrgPolicySettingsValues[K] | null | undefined,
): boolean {
  if (a === undefined || a === null || b === undefined || b === null) {
    return (a ?? null) === (b ?? null);
  }
  if (key === "enabledPresets") {
    const left = [...(a as string[])].sort();
    const right = [...(b as string[])].sort();
    return left.length === right.length && left.every((val, idx) => val === right[idx]);
  }
  return a === b;
}

function resolveSingleSetting<K extends OrgPolicySettingKey>(
  key: K,
  organizationValue: OrgPolicySettingsValues[K] | null,
  repositoryValue: OrgPolicySettingsValues[K] | null,
  isLocked: boolean,
  blockedAttempts: LockedOverrideAttempt[],
): EffectivePolicySetting<K> {
  const meta = ORG_POLICY_SETTING_METADATA[key];
  const defaultValue = SYSTEM_DEFAULT_POLICY_VALUES[key];

  const inheritedValue = organizationValue !== null ? organizationValue : defaultValue;
  const inheritedOrigin: PolicyOrigin = organizationValue !== null ? "organization" : "default";

  if (isLocked) {
    if (repositoryValue !== null && !areSettingValuesEqual(key, repositoryValue, inheritedValue)) {
      blockedAttempts.push({
        target: "setting",
        key,
        label: meta.label,
        attemptedValue: repositoryValue,
        enforcedValue: inheritedValue,
        enforcedOrigin: inheritedOrigin,
        message: `Locked organization setting "${meta.label}" (${key}) cannot be overridden at repository level.`,
      });
    }

    return {
      key,
      label: meta.label,
      description: meta.description,
      value: inheritedValue,
      origin: inheritedOrigin,
      isLocked: true,
      organizationValue,
      repositoryValue,
      defaultValue,
    };
  }

  if (repositoryValue !== null) {
    return {
      key,
      label: meta.label,
      description: meta.description,
      value: repositoryValue,
      origin: "repository",
      isLocked: false,
      organizationValue,
      repositoryValue,
      defaultValue,
    };
  }

  return {
    key,
    label: meta.label,
    description: meta.description,
    value: inheritedValue,
    origin: inheritedOrigin,
    isLocked: false,
    organizationValue,
    repositoryValue,
    defaultValue,
  };
}

/**
 * Resolves the complete effective policy configuration for a repository,
 * attributing every setting and policy rule to "organization", "repository", or "default"
 * and enforcing organization locks.
 */
export function resolveEffectiveRepositoryPolicy(input: {
  organizationPolicySet?: OrganizationPolicySetInput | null;
  repositoryOverride?: RepositoryPolicyOverrideInput | null;
  policyTemplates?: readonly PolicyTemplateBaselineInput[];
}): EffectiveRepositoryPolicy {
  const orgSet = input.organizationPolicySet ?? null;
  const repoOverride = input.repositoryOverride ?? null;
  const templates = input.policyTemplates ?? [];

  const lockedSettingsSet = new Set<OrgPolicySettingKey>(
    (orgSet?.lockedSettings ?? []).filter(isOrgPolicySettingKey),
  );
  const lockedPolicyIdsSet = new Set<string>(orgSet?.lockedPolicyIds ?? []);

  const blockedAttempts: LockedOverrideAttempt[] = [];

  const resolveSetting = <K extends OrgPolicySettingKey>(key: K) => {
    const orgVal = normalizeSettingCandidate(
      key,
      orgSet?.[key],
      key === "enabledPresets"
        ? {
            treatEmptyPresetsAsSet:
              Array.isArray(orgSet?.enabledPresets) && orgSet!.enabledPresets!.length > 0,
          }
        : undefined,
    );
    const repoVal = normalizeSettingCandidate(
      key,
      repoOverride?.[key],
      key === "enabledPresets"
        ? { treatEmptyPresetsAsSet: repoOverride?.hasPresetsOverride === true }
        : undefined,
    );

    return resolveSingleSetting(key, orgVal, repoVal, lockedSettingsSet.has(key), blockedAttempts);
  };

  const settings = {
    gateBlockOn: resolveSetting("gateBlockOn"),
    gateReviewOn: resolveSetting("gateReviewOn"),
    minCommentConfidence: resolveSetting("minCommentConfidence"),
    minBlockingConfidence: resolveSetting("minBlockingConfidence"),
    filterBlocking: resolveSetting("filterBlocking"),
    includeDefaults: resolveSetting("includeDefaults"),
    skipDrafts: resolveSetting("skipDrafts"),
    requestChangesOnCritical: resolveSetting("requestChangesOnCritical"),
    commitEmailCheckEnabled: resolveSetting("commitEmailCheckEnabled"),
    enabledPresets: resolveSetting("enabledPresets"),
  };

  const orgRuleByTemplateId = new Map<string, OrganizationPolicyRuleInput>();
  for (const rule of orgSet?.ruleDefaults ?? []) {
    orgRuleByTemplateId.set(rule.policyTemplateId, rule);
    if (rule.isLocked) {
      lockedPolicyIdsSet.add(rule.policyTemplateId);
    }
  }

  const repoRuleByTemplateId = new Map<string, RepositoryPolicyRuleOverrideInput>();
  for (const override of repoOverride?.ruleOverrides ?? []) {
    repoRuleByTemplateId.set(override.policyTemplateId, override);
  }

  const rules: EffectivePolicyRule[] = templates.map((template) => {
    const defaultSeverity = normalizeSeverity(template.severity) as StoredSeverity;
    const defaultMode = resolveEffectiveEnforcementMode(template.enforcementMode, null);
    const defaultState = {
      isActive: Boolean(template.isDefault),
      severity: defaultSeverity,
      enforcementMode: defaultMode,
    };

    const orgRule = orgRuleByTemplateId.get(template.id) ?? null;
    const organizationState = orgRule
      ? {
          isActive: Boolean(orgRule.isActive),
          severity: resolveEffectivePolicySeverity(
            defaultSeverity,
            orgRule.severityOverride ?? null,
          ) as StoredSeverity,
          enforcementMode: resolveEffectiveEnforcementMode(
            defaultMode,
            orgRule.enforcementMode ?? null,
          ),
        }
      : null;

    const repoRule = repoRuleByTemplateId.get(template.id) ?? null;
    const repositoryState =
      repoRule &&
      (repoRule.isActive !== undefined ||
        repoRule.severityOverride !== undefined ||
        repoRule.enforcementMode !== undefined)
        ? {
            isActive: repoRule.isActive ?? null,
            severityOverride: repoRule.severityOverride
              ? (normalizeSeverity(repoRule.severityOverride) as StoredSeverity)
              : null,
            enforcementMode: repoRule.enforcementMode ?? null,
          }
        : null;

    const isRuleLocked = lockedPolicyIdsSet.has(template.id) || orgRule?.isLocked === true;
    const inheritedState = organizationState ?? defaultState;
    const inheritedOrigin: PolicyOrigin = organizationState ? "organization" : "default";

    if (repositoryState) {
      const repoEffectiveState = {
        isActive: repositoryState.isActive ?? inheritedState.isActive,
        severity: repositoryState.severityOverride
          ? (resolveEffectivePolicySeverity(
              inheritedState.severity,
              repositoryState.severityOverride,
            ) as StoredSeverity)
          : inheritedState.severity,
        enforcementMode: repositoryState.enforcementMode
          ? resolveEffectiveEnforcementMode(
              inheritedState.enforcementMode,
              repositoryState.enforcementMode,
            )
          : inheritedState.enforcementMode,
      };

      const differsFromInherited =
        repoEffectiveState.isActive !== inheritedState.isActive ||
        repoEffectiveState.severity !== inheritedState.severity ||
        repoEffectiveState.enforcementMode !== inheritedState.enforcementMode;

      if (isRuleLocked) {
        if (differsFromInherited) {
          blockedAttempts.push({
            target: "policy",
            key: template.id,
            label: template.name,
            attemptedValue: repoEffectiveState,
            enforcedValue: inheritedState,
            enforcedOrigin: inheritedOrigin,
            message: `Locked organization policy "${template.name}" cannot be overridden at repository level.`,
          });
        }

        return {
          policyTemplateId: template.id,
          name: template.name,
          description: template.description ?? "",
          isActive: inheritedState.isActive,
          severity: inheritedState.severity,
          enforcementMode: inheritedState.enforcementMode,
          origin: inheritedOrigin,
          isLocked: true,
          defaultState,
          organizationState,
          repositoryState,
        };
      }

      if (differsFromInherited || repositoryState.isActive !== null) {
        return {
          policyTemplateId: template.id,
          name: template.name,
          description: template.description ?? "",
          isActive: repoEffectiveState.isActive,
          severity: repoEffectiveState.severity,
          enforcementMode: repoEffectiveState.enforcementMode,
          origin: "repository",
          isLocked: false,
          defaultState,
          organizationState,
          repositoryState,
        };
      }
    }

    return {
      policyTemplateId: template.id,
      name: template.name,
      description: template.description ?? "",
      isActive: inheritedState.isActive,
      severity: inheritedState.severity,
      enforcementMode: inheritedState.enforcementMode,
      origin: inheritedOrigin,
      isLocked: isRuleLocked,
      defaultState,
      organizationState,
      repositoryState,
    };
  });

  return {
    organizationSlug: orgSet?.organizationSlug ?? "default",
    organizationPolicySetId: orgSet?.id ?? null,
    organizationPolicySetName: orgSet?.name ?? "Organization Default Policy Set",
    settings,
    rules,
    lockedSettings: Array.from(lockedSettingsSet),
    lockedPolicyIds: Array.from(lockedPolicyIdsSet),
    blockedAttempts,
  };
}

export interface RepositoryOverridePatchInput {
  settings?: Partial<{
    [K in OrgPolicySettingKey]: OrgPolicySettingsValues[K] | null;
  }>;
  rules?: Array<{
    policyTemplateId: string;
    isActive?: boolean | null;
    severityOverride?: StoredSeverity | null;
    enforcementMode?: PolicyEnforcementMode | null;
    reset?: boolean;
  }>;
}

export interface RepositoryOverrideValidationResult {
  allowed: boolean;
  blockedAttempts: LockedOverrideAttempt[];
  changedSettings: Array<{
    key: OrgPolicySettingKey;
    previousValue: unknown;
    nextValue: unknown;
  }>;
  changedRules: Array<{
    policyTemplateId: string;
    name: string;
    previousValue: unknown;
    nextValue: unknown;
  }>;
}

/**
 * Validates a proposed repository override update against organization locks
 * before persistence, reporting every blocked locked setting/policy and listing
 * non-locked changes for auditing.
 */
export function validateRepositoryPolicyOverridePatch(input: {
  organizationPolicySet?: OrganizationPolicySetInput | null;
  existingRepositoryOverride?: RepositoryPolicyOverrideInput | null;
  policyTemplates?: readonly PolicyTemplateBaselineInput[];
  patch: RepositoryOverridePatchInput;
}): RepositoryOverrideValidationResult {
  const effectiveBefore = resolveEffectiveRepositoryPolicy({
    organizationPolicySet: input.organizationPolicySet,
    repositoryOverride: input.existingRepositoryOverride,
    policyTemplates: input.policyTemplates,
  });

  const lockedSettings = new Set(effectiveBefore.lockedSettings);
  const lockedPolicies = new Set(effectiveBefore.lockedPolicyIds);
  const templatesById = new Map((input.policyTemplates ?? []).map((t) => [t.id, t]));
  const existingRepoRulesById = new Map(
    (input.existingRepositoryOverride?.ruleOverrides ?? []).map((r) => [r.policyTemplateId, r]),
  );

  const blockedAttempts: LockedOverrideAttempt[] = [];
  const changedSettings: RepositoryOverrideValidationResult["changedSettings"] = [];
  const changedRules: RepositoryOverrideValidationResult["changedRules"] = [];

  if (input.patch.settings) {
    for (const key of ORG_POLICY_SETTING_KEYS) {
      if (!(key in input.patch.settings)) continue;
      const rawNext = input.patch.settings[key];
      const currentSetting = effectiveBefore.settings[key];
      const prevRepoVal = currentSetting.repositoryValue;

      if (rawNext === null || rawNext === undefined) {
        if (prevRepoVal !== null) {
          changedSettings.push({
            key,
            previousValue: prevRepoVal,
            nextValue: null,
          });
        }
        continue;
      }

      const normalizedNext = normalizeSettingCandidate(
        key,
        rawNext,
        key === "enabledPresets" ? { treatEmptyPresetsAsSet: true } : undefined,
      );

      if (lockedSettings.has(key)) {
        if (
          normalizedNext !== null &&
          !areSettingValuesEqual(key, normalizedNext, currentSetting.value)
        ) {
          blockedAttempts.push({
            target: "setting",
            key,
            label: currentSetting.label,
            attemptedValue: normalizedNext,
            enforcedValue: currentSetting.value,
            enforcedOrigin: currentSetting.origin,
            message: `Locked organization setting "${currentSetting.label}" (${key}) cannot be overridden at repository level.`,
          });
        }
        continue;
      }

      if (normalizedNext !== null && !areSettingValuesEqual(key, prevRepoVal, normalizedNext)) {
        changedSettings.push({
          key,
          previousValue: prevRepoVal,
          nextValue: normalizedNext,
        });
      }
    }
  }

  if (Array.isArray(input.patch.rules)) {
    const effectiveRuleById = new Map(effectiveBefore.rules.map((r) => [r.policyTemplateId, r]));
    for (const rulePatch of input.patch.rules) {
      const effectiveRule = effectiveRuleById.get(rulePatch.policyTemplateId);
      const template = templatesById.get(rulePatch.policyTemplateId);
      const label = effectiveRule?.name ?? template?.name ?? rulePatch.policyTemplateId;
      const existingRepoRule = existingRepoRulesById.get(rulePatch.policyTemplateId) ?? null;

      if (rulePatch.reset) {
        if (existingRepoRule) {
          changedRules.push({
            policyTemplateId: rulePatch.policyTemplateId,
            name: label,
            previousValue: existingRepoRule,
            nextValue: null,
          });
        }
        continue;
      }

      const inherited = effectiveRule?.organizationState ?? effectiveRule?.defaultState ?? null;
      const candidateActive =
        rulePatch.isActive !== undefined && rulePatch.isActive !== null
          ? Boolean(rulePatch.isActive)
          : (inherited?.isActive ?? true);
      const candidateSeverity = rulePatch.severityOverride
        ? (normalizeSeverity(rulePatch.severityOverride) as StoredSeverity)
        : (inherited?.severity ?? "HIGH");
      const candidateMode = rulePatch.enforcementMode
        ? rulePatch.enforcementMode
        : (inherited?.enforcementMode ?? "ENFORCE");

      if (lockedPolicies.has(rulePatch.policyTemplateId) || effectiveRule?.isLocked) {
        const differs =
          inherited !== null &&
          (candidateActive !== inherited.isActive ||
            candidateSeverity !== inherited.severity ||
            candidateMode !== inherited.enforcementMode);

        if (differs) {
          blockedAttempts.push({
            target: "policy",
            key: rulePatch.policyTemplateId,
            label,
            attemptedValue: {
              isActive: candidateActive,
              severity: candidateSeverity,
              enforcementMode: candidateMode,
            },
            enforcedValue: inherited,
            enforcedOrigin: effectiveRule?.origin ?? "organization",
            message: `Locked organization policy "${label}" cannot be overridden at repository level.`,
          });
        }
        continue;
      }

      changedRules.push({
        policyTemplateId: rulePatch.policyTemplateId,
        name: label,
        previousValue: existingRepoRule,
        nextValue: {
          isActive: rulePatch.isActive ?? null,
          severityOverride: rulePatch.severityOverride ?? null,
          enforcementMode: rulePatch.enforcementMode ?? null,
        },
      });
    }
  }

  return {
    allowed: blockedAttempts.length === 0,
    blockedAttempts,
    changedSettings,
    changedRules,
  };
}
