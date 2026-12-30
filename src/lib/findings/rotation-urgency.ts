import { redactRotationNote } from "./secret-rotation";
import {
  computeSecretRotationUrgencyDecay,
  type SecretDecayUrgencyResult,
} from "./urgency-rewrite-verifier";
import {
  detectFindingFlappingState,
  type FindingTransitionPoint,
  type FlappingStateEvaluation,
} from "./flapping-lineage-guard";

export type SecretProviderCategory =
  | "CLOUD_IAM"
  | "PAYMENT_KEY"
  | "SIGNING_KEY"
  | "CI_CD_TOKEN"
  | "READ_ONLY_TOKEN"
  | "GENERIC";

export type RotationUrgencyTier = "IMMEDIATE" | "URGENT" | "STANDARD" | "ROTATED";

export interface SecretRotationUrgencyInput {
  id: string;
  providerCategory: SecretProviderCategory | string;
  firstSeenAt: Date | string;
  isPublicRepo?: boolean;
  rotationConfirmedAt?: Date | string | null;
  note?: string | null;
  now?: Date;
}

export interface SecretRotationUrgencyScore {
  id: string;
  providerCategory: string;
  urgencyScore: number;
  tier: RotationUrgencyTier;
  exposureHours: number;
  isPublicRepo: boolean;
  redactedSummary: string;
}

export interface ReappearableFindingLike {
  fingerprint: string;
  fileLocation?: string;
}

export interface FindingReappearanceReconciliation<
  T extends ReappearableFindingLike = ReappearableFindingLike,
> {
  eligibleForAutoResolve: T[];
  blockedByReappearance: T[];
}

const PROVIDER_BLAST_RADIUS_WEIGHT: Record<string, number> = {
  CLOUD_IAM: 50,
  PAYMENT_KEY: 50,
  SIGNING_KEY: 45,
  CI_CD_TOKEN: 40,
  GENERIC: 25,
  READ_ONLY_TOKEN: 15,
};

/**
 * Scores secret-rotation urgency from provider blast radius, exposure age,
 * and repository visibility without retaining or returning raw secret literals.
 */
export function scoreSecretRotationUrgency(
  input: SecretRotationUrgencyInput,
): SecretRotationUrgencyScore {
  const category = input.providerCategory.trim().toUpperCase() || "GENERIC";
  const now = input.now ?? new Date();
  const firstSeen = new Date(input.firstSeenAt);
  const exposureHours = Number.isNaN(firstSeen.getTime())
    ? 0
    : Math.max(0, Number(((now.getTime() - firstSeen.getTime()) / (1000 * 60 * 60)).toFixed(2)));

  const redactedSummary = input.note ? redactRotationNote(input.note) : `${category} credential`;

  if (input.rotationConfirmedAt) {
    return {
      id: input.id,
      providerCategory: category,
      urgencyScore: 0,
      tier: "ROTATED",
      exposureHours,
      isPublicRepo: Boolean(input.isPublicRepo),
      redactedSummary,
    };
  }

  const blastWeight = PROVIDER_BLAST_RADIUS_WEIGHT[category] ?? 25;
  const ageWeight = Math.min(30, Math.round((exposureHours / 24) * 5));
  const publicBoost = input.isPublicRepo ? 20 : 0;
  const urgencyScore = Math.min(100, blastWeight + ageWeight + publicBoost);

  let tier: RotationUrgencyTier = "STANDARD";
  if (urgencyScore >= 75) tier = "IMMEDIATE";
  else if (urgencyScore >= 50) tier = "URGENT";

  return {
    id: input.id,
    providerCategory: category,
    urgencyScore,
    tier,
    exposureHours,
    isPublicRepo: Boolean(input.isPublicRepo),
    redactedSummary,
  };
}

/**
 * Prevents premature auto-resolution for any finding fingerprint that reappears
 * in the latest scan snapshot.
 */
export function reconcileReappearingFindings<T extends ReappearableFindingLike>(
  candidates: readonly T[],
  currentScanFingerprints: ReadonlySet<string> | readonly string[],
): FindingReappearanceReconciliation<T> {
  const activeSet =
    currentScanFingerprints instanceof Set
      ? currentScanFingerprints
      : new Set(currentScanFingerprints);

  const eligibleForAutoResolve: T[] = [];
  const blockedByReappearance: T[] = [];

  for (const item of candidates) {
    if (activeSet.has(item.fingerprint)) {
      blockedByReappearance.push(item);
    } else {
      eligibleForAutoResolve.push(item);
    }
  }

  return { eligibleForAutoResolve, blockedByReappearance };
}

export function computeSecretRotationUrgencyWithDecay(
  input: SecretRotationUrgencyInput & { onDefaultBranch?: boolean; slaBudgetHours?: number },
): SecretRotationUrgencyScore & { decay: SecretDecayUrgencyResult } {
  const base = scoreSecretRotationUrgency(input);
  const decay = computeSecretRotationUrgencyDecay({
    baseUrgencyScore: base.urgencyScore,
    exposureHours: base.exposureHours,
    isPublicRepo: base.isPublicRepo,
    onDefaultBranch: Boolean(input.onDefaultBranch),
    rotated: base.tier === "ROTATED",
    slaBudgetHours: input.slaBudgetHours,
  });
  return { ...base, decay };
}

/**
 * Evaluates secret rotation urgency while preserving the earliest historical
 * detection timestamp across flapping appearances/disappearances in commit diffs.
 */
export function reconcileFlappingSecretExposure(input: {
  id: string;
  providerCategory: SecretProviderCategory | string;
  transitions: readonly FindingTransitionPoint[];
  rotationConfirmedAt?: Date | string | null;
  isPublicRepo?: boolean;
  note?: string | null;
  now?: Date;
}): {
  urgency: SecretRotationUrgencyScore;
  flapping: FlappingStateEvaluation;
} {
  const now = input.now ?? new Date();
  const flapping = detectFindingFlappingState(input.transitions, { nowMs: now.getTime() });
  const firstSeenAt =
    flapping.preservedFirstDetectedAtMs !== null
      ? new Date(flapping.preservedFirstDetectedAtMs)
      : now;

  const urgency = scoreSecretRotationUrgency({
    id: input.id,
    providerCategory: input.providerCategory,
    firstSeenAt,
    isPublicRepo: input.isPublicRepo,
    rotationConfirmedAt: input.rotationConfirmedAt,
    note: input.note,
    now,
  });

  return { urgency, flapping };
}
