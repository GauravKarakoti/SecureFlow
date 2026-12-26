export type PolicyOverrideTier = "ORG" | "REPO" | "BRANCH";
export type EffectivePolicyAction = "BLOCK" | "WARN" | "OFF";

export interface PolicyOverrideEntry {
  ruleId: string;
  tier: PolicyOverrideTier;
  action: EffectivePolicyAction;
  lockedByOrg?: boolean;
}

export interface EffectiveOverrideResolution {
  ruleId: string;
  effectiveAction: EffectivePolicyAction;
  winningTier: PolicyOverrideTier;
  relaxationBlocked: boolean;
  reason?: string;
}

const TIER_RANK: Record<PolicyOverrideTier, number> = {
  ORG: 1,
  REPO: 2,
  BRANCH: 3,
};

const ACTION_STRICTNESS: Record<EffectivePolicyAction, number> = {
  BLOCK: 3,
  WARN: 2,
  OFF: 1,
};

export function resolveEffectivePolicyAction(
  overrides: readonly PolicyOverrideEntry[],
  options: { allowRepoRelaxation?: boolean } = {},
): EffectiveOverrideResolution | null {
  if (!overrides || overrides.length === 0) return null;

  const allowRepoRelaxation = options.allowRepoRelaxation ?? false;
  const sorted = [...overrides].sort((a, b) => TIER_RANK[a.tier] - TIER_RANK[b.tier]);

  const orgEntry = sorted.find((o) => o.tier === "ORG");
  const mostSpecific = sorted[sorted.length - 1]!;

  if (
    orgEntry &&
    (orgEntry.lockedByOrg || !allowRepoRelaxation) &&
    ACTION_STRICTNESS[mostSpecific.action] < ACTION_STRICTNESS[orgEntry.action]
  ) {
    return {
      ruleId: orgEntry.ruleId,
      effectiveAction: orgEntry.action,
      winningTier: "ORG",
      relaxationBlocked: true,
      reason: `RELAXATION_BLOCKED: ${mostSpecific.tier} cannot relax ORG ${orgEntry.action} to ${mostSpecific.action}`,
    };
  }

  return {
    ruleId: mostSpecific.ruleId,
    effectiveAction: mostSpecific.action,
    winningTier: mostSpecific.tier,
    relaxationBlocked: false,
  };
}
