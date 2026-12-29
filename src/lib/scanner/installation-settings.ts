/**
 * Installation Settings & Hierarchical Configuration Resolution Engine (#2010)
 *
 * Resolves effective security configuration across three layers:
 *   1. Built-in system defaults (lowest precedence)
 *   2. Installation-level baseline defaults
 *   3. Repository .secureflow.json (highest precedence, unless setting is locked)
 *
 * When an admin locks specific settings (e.g. 'gateBlockOn', 'minCommentConfidence', 'includeDefaults'),
 * repository .secureflow.json configurations are prevented from weakening the baseline.
 *
 * Tracks the effective value, its originating source ("built-in", "installation", or "repository"),
 * and whether the setting is locked.
 */

import {
  type GateConfig,
  type GateLevel,
  DEFAULT_GATE_CONFIG,
  DEFAULT_SKIP_LABEL,
  DEFAULT_SKIP_LABELS,
  parseGateLevel,
  isAuthorSkipped,
} from "./gate-config";
import {
  type ConfidenceLevel,
  DEFAULT_MIN_COMMENT_CONFIDENCE,
  parseConfidence,
  confidenceRank,
} from "@/lib/confidence";
import { severityRank } from "@/lib/severity";

export type SettingSource = "built-in" | "installation" | "repository";

export interface SettingValueWithSource<T> {
  value: T;
  source: SettingSource;
  isLocked: boolean;
}

export interface InstallationSettingsDto {
  installationId?: string;
  gateBlockOn?: GateLevel | null;
  gateReviewOn?: GateLevel | null;
  minCommentConfidence?: ConfidenceLevel | null;
  minBlockingConfidence?: ConfidenceLevel | null;
  filterBlocking?: boolean | null;
  includeDefaults?: boolean | null;
  skipDrafts?: boolean | null;
  skipAuthors?: string[] | null;
  lockedSettings?: string[];
  monthlyTokenBudget?: number | null;
  budgetExhaustedAction?: "DETERMINISTIC_ONLY" | "PAUSE_SCANS" | null;
  secretLivenessVerificationEnabled?: boolean;
  secretLivenessAcknowledgedBy?: string | null;
  secretLivenessAcknowledgedAt?: string | null;
  secretLivenessAcknowledgedText?: string | null;
}

export interface EffectiveResolvedSettings {
  gateBlockOn: SettingValueWithSource<GateLevel>;
  gateReviewOn: SettingValueWithSource<GateLevel>;
  minCommentConfidence: SettingValueWithSource<ConfidenceLevel>;
  minBlockingConfidence?: SettingValueWithSource<ConfidenceLevel>;
  filterBlocking?: SettingValueWithSource<boolean>;
  includeDefaults: SettingValueWithSource<boolean>;
  skipDrafts: SettingValueWithSource<boolean>;
  skipAuthors: SettingValueWithSource<string[]>;
}

export const LOCKABLE_SETTING_KEYS = [
  "gateBlockOn",
  "gateReviewOn",
  "minCommentConfidence",
  "minBlockingConfidence",
  "filterBlocking",
  "includeDefaults",
  "skipDrafts",
  "skipAuthors",
] as const;

export type LockableSettingKey = (typeof LOCKABLE_SETTING_KEYS)[number];

/**
 * Checks if a proposed repository severity weakens a locked baseline threshold.
 * For gate levels: CRITICAL(0) > HIGH(1) > MEDIUM(2) > LOW(3) > NONE(4).
 * A repository setting weakens the baseline if its severity rank is higher (less strict/severe)
 * than the locked baseline rank.
 */
export function isSeverityWeaker(candidate: GateLevel, baseline: GateLevel): boolean {
  // severityRank returns lower number for more severe level (e.g. CRITICAL=0, HIGH=1, NONE=4)
  const candidateRank = severityRank(candidate);
  const baselineRank = severityRank(baseline);
  return candidateRank > baselineRank;
}

/**
 * Checks if a proposed repository confidence threshold weakens a locked baseline.
 * Confidence ranks: HIGH(3) > MEDIUM(2) > LOW(1).
 * Weakening occurs if candidate rank is lower than baseline.
 */
export function isConfidenceWeaker(candidate: ConfidenceLevel, baseline: ConfidenceLevel): boolean {
  return confidenceRank(candidate) < confidenceRank(baseline);
}

export interface RepoSkipOverrides {
  skipDrafts?: boolean | null;
  skipLabelEnabled?: boolean | null;
  skipLabel?: string | null;
  commentOnClean?: boolean | null;
}

/**
 * Resolves effective settings across Built-in, Installation, and Repository layers.
 */
export function resolveEffectiveSettings(
  repoConfig?: Partial<GateConfig> | null,
  installationSettings?: InstallationSettingsDto | null,
  repoOverrides?: RepoSkipOverrides | null,
): EffectiveResolvedSettings {
  const lockedKeys = new Set(installationSettings?.lockedSettings || []);

  // 1. gateBlockOn
  let gateBlockOn: SettingValueWithSource<GateLevel>;
  const instBlockOn = installationSettings?.gateBlockOn
    ? parseGateLevel(installationSettings.gateBlockOn)
    : null;
  const repoBlockOn = repoConfig?.blockOn ? parseGateLevel(repoConfig.blockOn) : null;
  const isBlockOnLocked = lockedKeys.has("gateBlockOn") && instBlockOn !== null;

  if (isBlockOnLocked) {
    // If locked, repository cannot weaken baseline
    if (repoBlockOn !== null && !isSeverityWeaker(repoBlockOn, instBlockOn)) {
      gateBlockOn = { value: repoBlockOn, source: "repository", isLocked: true };
    } else {
      gateBlockOn = { value: instBlockOn, source: "installation", isLocked: true };
    }
  } else if (repoBlockOn !== null) {
    gateBlockOn = { value: repoBlockOn, source: "repository", isLocked: false };
  } else if (instBlockOn !== null) {
    gateBlockOn = { value: instBlockOn, source: "installation", isLocked: false };
  } else {
    gateBlockOn = {
      value: DEFAULT_GATE_CONFIG.blockOn,
      source: "built-in",
      isLocked: false,
    };
  }

  // 2. gateReviewOn
  let gateReviewOn: SettingValueWithSource<GateLevel>;
  const instReviewOn = installationSettings?.gateReviewOn
    ? parseGateLevel(installationSettings.gateReviewOn)
    : null;
  const repoReviewOn = repoConfig?.reviewOn ? parseGateLevel(repoConfig.reviewOn) : null;
  const isReviewOnLocked = lockedKeys.has("gateReviewOn") && instReviewOn !== null;

  if (isReviewOnLocked) {
    if (repoReviewOn !== null && !isSeverityWeaker(repoReviewOn, instReviewOn)) {
      gateReviewOn = { value: repoReviewOn, source: "repository", isLocked: true };
    } else {
      gateReviewOn = { value: instReviewOn, source: "installation", isLocked: true };
    }
  } else if (repoReviewOn !== null) {
    gateReviewOn = { value: repoReviewOn, source: "repository", isLocked: false };
  } else if (instReviewOn !== null) {
    gateReviewOn = { value: instReviewOn, source: "installation", isLocked: false };
  } else {
    gateReviewOn = {
      value: DEFAULT_GATE_CONFIG.reviewOn,
      source: "built-in",
      isLocked: false,
    };
  }

  // 3. minCommentConfidence
  let minCommentConfidence: SettingValueWithSource<ConfidenceLevel>;
  const instMinConfidence = installationSettings?.minCommentConfidence
    ? parseConfidence(installationSettings.minCommentConfidence)
    : null;
  const repoMinConfidence = repoConfig?.minCommentConfidence
    ? parseConfidence(repoConfig.minCommentConfidence)
    : null;
  const isConfidenceLocked = lockedKeys.has("minCommentConfidence") && instMinConfidence !== null;

  if (isConfidenceLocked) {
    if (repoMinConfidence !== null && !isConfidenceWeaker(repoMinConfidence, instMinConfidence)) {
      minCommentConfidence = {
        value: repoMinConfidence,
        source: "repository",
        isLocked: true,
      };
    } else {
      minCommentConfidence = {
        value: instMinConfidence,
        source: "installation",
        isLocked: true,
      };
    }
  } else if (repoMinConfidence !== null) {
    minCommentConfidence = {
      value: repoMinConfidence,
      source: "repository",
      isLocked: false,
    };
  } else if (instMinConfidence !== null) {
    minCommentConfidence = {
      value: instMinConfidence,
      source: "installation",
      isLocked: false,
    };
  } else {
    minCommentConfidence = {
      value: DEFAULT_MIN_COMMENT_CONFIDENCE,
      source: "built-in",
      isLocked: false,
    };
  }

  // 3b. filterBlocking (ignore findings below minimum confidence when blocking)
  let filterBlocking: SettingValueWithSource<boolean>;
  const instFilterBlocking =
    typeof installationSettings?.filterBlocking === "boolean"
      ? installationSettings.filterBlocking
      : null;
  const repoFilterBlocking =
    typeof repoConfig?.filterBlocking === "boolean" ? repoConfig.filterBlocking : null;
  const isFilterBlockingLocked = lockedKeys.has("filterBlocking") && instFilterBlocking !== null;

  if (isFilterBlockingLocked) {
    // Locking filterBlocking=false prevents repositories from bypassing blocking on low confidence;
    // locking filterBlocking=true preserves the baseline opt-in unless tightened to false.
    if (instFilterBlocking === true && repoFilterBlocking === false) {
      filterBlocking = { value: false, source: "repository", isLocked: true };
    } else {
      filterBlocking = { value: instFilterBlocking, source: "installation", isLocked: true };
    }
  } else if (repoFilterBlocking !== null) {
    filterBlocking = { value: repoFilterBlocking, source: "repository", isLocked: false };
  } else if (instFilterBlocking !== null) {
    filterBlocking = { value: instFilterBlocking, source: "installation", isLocked: false };
  } else {
    filterBlocking = {
      value: DEFAULT_GATE_CONFIG.filterBlocking ?? false,
      source: "built-in",
      isLocked: false,
    };
  }

  // 3c. minBlockingConfidence (defaults to minCommentConfidence when unspecified)
  let minBlockingConfidence: SettingValueWithSource<ConfidenceLevel>;
  const instMinBlocking = installationSettings?.minBlockingConfidence
    ? parseConfidence(installationSettings.minBlockingConfidence)
    : null;
  const repoMinBlocking = repoConfig?.minBlockingConfidence
    ? parseConfidence(repoConfig.minBlockingConfidence)
    : null;
  const isMinBlockingLocked = lockedKeys.has("minBlockingConfidence") && instMinBlocking !== null;

  if (isMinBlockingLocked) {
    // Lower rank blocks more findings (stricter); higher rank ignores more findings (weaker).
    if (repoMinBlocking !== null && !isConfidenceWeaker(instMinBlocking, repoMinBlocking)) {
      minBlockingConfidence = {
        value: repoMinBlocking,
        source: "repository",
        isLocked: true,
      };
    } else {
      minBlockingConfidence = {
        value: instMinBlocking,
        source: "installation",
        isLocked: true,
      };
    }
  } else if (repoMinBlocking !== null) {
    minBlockingConfidence = {
      value: repoMinBlocking,
      source: "repository",
      isLocked: false,
    };
  } else if (instMinBlocking !== null) {
    minBlockingConfidence = {
      value: instMinBlocking,
      source: "installation",
      isLocked: false,
    };
  } else {
    minBlockingConfidence = {
      value: minCommentConfidence.value,
      source: minCommentConfidence.source,
      isLocked: false,
    };
  }

  // 4. includeDefaults (default ignore patterns)
  let includeDefaults: SettingValueWithSource<boolean>;
  const isIncludeDefaultsLocked = lockedKeys.has("includeDefaults");
  const instIncludeDefaults =
    typeof installationSettings?.includeDefaults === "boolean"
      ? installationSettings.includeDefaults
      : null;
  const repoIncludeDefaults =
    typeof repoConfig?.includeDefaults === "boolean" ? repoConfig.includeDefaults : null;

  if (isIncludeDefaultsLocked && instIncludeDefaults !== null) {
    includeDefaults = {
      value: instIncludeDefaults,
      source: "installation",
      isLocked: true,
    };
  } else if (repoIncludeDefaults !== null) {
    includeDefaults = {
      value: repoIncludeDefaults,
      source: "repository",
      isLocked: false,
    };
  } else if (instIncludeDefaults !== null) {
    includeDefaults = {
      value: instIncludeDefaults,
      source: "installation",
      isLocked: false,
    };
  } else {
    includeDefaults = {
      value: true,
      source: "built-in",
      isLocked: false,
    };
  }

  // 5. skipDrafts
  let skipDrafts: SettingValueWithSource<boolean>;
  const isSkipDraftsLocked = lockedKeys.has("skipDrafts");
  const instSkipDrafts =
    typeof installationSettings?.skipDrafts === "boolean" ? installationSettings.skipDrafts : null;
  const repoDashboardSkipDrafts =
    typeof repoOverrides?.skipDrafts === "boolean" ? repoOverrides.skipDrafts : null;
  const repoSkipDrafts = typeof repoConfig?.skipDrafts === "boolean" ? repoConfig.skipDrafts : null;

  if (isSkipDraftsLocked && instSkipDrafts !== null) {
    skipDrafts = {
      value: instSkipDrafts,
      source: "installation",
      isLocked: true,
    };
  } else if (repoDashboardSkipDrafts !== null) {
    skipDrafts = {
      value: repoDashboardSkipDrafts,
      source: "repository",
      isLocked: false,
    };
  } else if (repoSkipDrafts !== null) {
    skipDrafts = {
      value: repoSkipDrafts,
      source: "repository",
      isLocked: false,
    };
  } else if (instSkipDrafts !== null) {
    skipDrafts = {
      value: instSkipDrafts,
      source: "installation",
      isLocked: false,
    };
  } else {
    skipDrafts = {
      value: false,
      source: "built-in",
      isLocked: false,
    };
  }

  // 6. skipAuthors
  let skipAuthors: SettingValueWithSource<string[]>;
  const isSkipAuthorsLocked = lockedKeys.has("skipAuthors");
  const instSkipAuthors =
    Array.isArray(installationSettings?.skipAuthors) && installationSettings.skipAuthors.length > 0
      ? installationSettings.skipAuthors
      : null;
  const repoSkipAuthors =
    Array.isArray(repoConfig?.skipAuthors) && repoConfig.skipAuthors.length > 0
      ? repoConfig.skipAuthors
      : null;

  if (isSkipAuthorsLocked && instSkipAuthors !== null) {
    skipAuthors = {
      value: instSkipAuthors,
      source: "installation",
      isLocked: true,
    };
  } else if (repoSkipAuthors !== null) {
    skipAuthors = {
      value: repoSkipAuthors,
      source: "repository",
      isLocked: false,
    };
  } else if (instSkipAuthors !== null) {
    skipAuthors = {
      value: instSkipAuthors,
      source: "installation",
      isLocked: false,
    };
  } else {
    skipAuthors = {
      value: [],
      source: "built-in",
      isLocked: false,
    };
  }

  return {
    gateBlockOn,
    gateReviewOn,
    minCommentConfidence,
    minBlockingConfidence,
    filterBlocking,
    includeDefaults,
    skipDrafts,
    skipAuthors,
  };
}

/**
 * Builds an effective GateConfig for scanEngine by merging resolved settings with
 * any repository-specific non-locked properties (e.g. overrides, paths, policyScopes).
 */
export function buildEffectiveGateConfig(
  repoConfig?: GateConfig | null,
  installationSettings?: InstallationSettingsDto | null,
  repoOverrides?: RepoSkipOverrides | null,
): GateConfig {
  const resolved = resolveEffectiveSettings(repoConfig, installationSettings, repoOverrides);

  const effectiveSkipLabelEnabled =
    typeof repoConfig?.skipLabelEnabled === "boolean"
      ? repoConfig.skipLabelEnabled
      : typeof repoOverrides?.skipLabelEnabled === "boolean"
        ? repoOverrides.skipLabelEnabled
        : true;

  const repoSkipLabelTrimmed = repoOverrides?.skipLabel?.trim();
  const effectiveSkipLabels =
    repoConfig?.skipLabels && repoConfig.skipLabels.length > 0
      ? repoConfig.skipLabels
      : repoSkipLabelTrimmed
        ? repoSkipLabelTrimmed.toLowerCase() === DEFAULT_SKIP_LABEL
          ? [...DEFAULT_SKIP_LABELS]
          : [repoSkipLabelTrimmed]
        : undefined;

  const effectiveCommentOnClean =
    typeof repoOverrides?.commentOnClean === "boolean"
      ? repoOverrides.commentOnClean
      : typeof repoConfig?.commentOnClean === "boolean"
        ? repoConfig.commentOnClean
        : true;

  return {
    ...DEFAULT_GATE_CONFIG,
    ...repoConfig,
    blockOn: resolved.gateBlockOn.value,
    reviewOn: resolved.gateReviewOn.value,
    minCommentConfidence: resolved.minCommentConfidence.value,
    minBlockingConfidence:
      resolved.minBlockingConfidence?.value ?? resolved.minCommentConfidence.value,
    filterBlocking: resolved.filterBlocking?.value ?? false,
    includeDefaults: resolved.includeDefaults.value,
    skipDrafts: resolved.skipDrafts.value,
    skipAuthors: resolved.skipAuthors.value,
    skipLabelEnabled: effectiveSkipLabelEnabled,
    commentOnClean: effectiveCommentOnClean,
    ...(effectiveSkipLabels ? { skipLabels: effectiveSkipLabels } : {}),
  };
}
