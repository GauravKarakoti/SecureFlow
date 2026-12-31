export type DecayUrgencyTier = "IMMEDIATE_P0" | "URGENT_P1" | "STANDARD_P2" | "ROTATED";

export interface SecretDecayUrgencyResult {
  tier: DecayUrgencyTier;
  urgencyScore: number;
  slaRemainingHours: number;
  slaBreached: boolean;
}

export interface RefSecretScanEntry {
  refName: string;
  commitHash: string;
  matchedFingerprints: readonly string[];
}

export interface HistoryRewriteVerificationResult {
  cleanRewrite: boolean;
  status: "CLEAN_REWRITE" | "RESIDUAL_EXPOSURE_DETECTED";
  offendingRefs: Array<{ refName: string; commitHash: string }>;
}

export function computeSecretRotationUrgencyDecay(input: {
  baseUrgencyScore: number;
  exposureHours: number;
  isPublicRepo: boolean;
  onDefaultBranch: boolean;
  rotated: boolean;
  slaBudgetHours?: number;
}): SecretDecayUrgencyResult {
  if (input.rotated) {
    return {
      tier: "ROTATED",
      urgencyScore: 0,
      slaRemainingHours: 0,
      slaBreached: false,
    };
  }

  const slaBudgetHours = Math.max(1, input.slaBudgetHours ?? (input.isPublicRepo ? 4 : 24));
  const branchBoost = input.onDefaultBranch ? 15 : 0;
  const ageDecayBoost = Math.min(25, Math.floor(Math.max(0, input.exposureHours) / 6) * 5);
  const urgencyScore = Math.min(
    100,
    Math.max(0, input.baseUrgencyScore + branchBoost + ageDecayBoost),
  );
  const slaRemainingHours = Math.max(
    0,
    Number((slaBudgetHours - Math.max(0, input.exposureHours)).toFixed(2)),
  );
  const slaBreached = input.exposureHours >= slaBudgetHours;

  let tier: DecayUrgencyTier = "STANDARD_P2";
  if (urgencyScore >= 80 || (input.isPublicRepo && input.onDefaultBranch)) {
    tier = "IMMEDIATE_P0";
  } else if (urgencyScore >= 55 || slaBreached) {
    tier = "URGENT_P1";
  }

  return {
    tier,
    urgencyScore,
    slaRemainingHours,
    slaBreached,
  };
}

export function verifySecretRemovedFromHistory(
  secretFingerprint: string,
  scannedRefs: readonly RefSecretScanEntry[],
): HistoryRewriteVerificationResult {
  const target = secretFingerprint.trim();
  const offendingRefs: Array<{ refName: string; commitHash: string }> = [];

  for (const ref of scannedRefs) {
    if (ref.matchedFingerprints.includes(target)) {
      offendingRefs.push({ refName: ref.refName, commitHash: ref.commitHash });
    }
  }

  return {
    cleanRewrite: offendingRefs.length === 0,
    status: offendingRefs.length === 0 ? "CLEAN_REWRITE" : "RESIDUAL_EXPOSURE_DETECTED",
    offendingRefs,
  };
}
