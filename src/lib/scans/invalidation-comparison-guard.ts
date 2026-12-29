export type EpochInvalidationReason =
  | "RULE_VERSION_CHANGED"
  | "POLICY_HASH_CHANGED"
  | "SHA_MISMATCH"
  | "TARGET_BRANCH_CHANGED";

export interface ScanEpochTuple {
  commitSha: string;
  ruleEngineVersion: string;
  policyHash: string;
  targetBranch?: string;
}

export interface CacheTupleValidityResult {
  status: "CACHE_HIT" | "CACHE_MISS";
  valid: boolean;
  reasons: EpochInvalidationReason[];
}

export function evaluateCacheKeyTupleValidity(
  cached: ScanEpochTuple,
  current: ScanEpochTuple,
): CacheTupleValidityResult {
  const reasons: EpochInvalidationReason[] = [];
  if (cached.commitSha.trim() !== current.commitSha.trim()) {
    reasons.push("SHA_MISMATCH");
  }
  if (cached.ruleEngineVersion.trim() !== current.ruleEngineVersion.trim()) {
    reasons.push("RULE_VERSION_CHANGED");
  }
  if (cached.policyHash.trim() !== current.policyHash.trim()) {
    reasons.push("POLICY_HASH_CHANGED");
  }
  if (
    cached.targetBranch &&
    current.targetBranch &&
    cached.targetBranch.trim() !== current.targetBranch.trim()
  ) {
    reasons.push("TARGET_BRANCH_CHANGED");
  }

  return {
    status: reasons.length === 0 ? "CACHE_HIT" : "CACHE_MISS",
    valid: reasons.length === 0,
    reasons,
  };
}

export function checkScanEpochsCompatible(
  baseEpoch: { ruleEngineVersion: string; policyHash: string },
  targetEpoch: { ruleEngineVersion: string; policyHash: string },
): { compatible: boolean; reason?: "INCOMPATIBLE_EPOCHS"; mismatches: string[] } {
  const mismatches: string[] = [];
  if (baseEpoch.ruleEngineVersion.trim() !== targetEpoch.ruleEngineVersion.trim()) {
    mismatches.push("ruleEngineVersion");
  }
  if (baseEpoch.policyHash.trim() !== targetEpoch.policyHash.trim()) {
    mismatches.push("policyHash");
  }
  return {
    compatible: mismatches.length === 0,
    ...(mismatches.length > 0 ? { reason: "INCOMPATIBLE_EPOCHS" as const } : {}),
    mismatches,
  };
}
