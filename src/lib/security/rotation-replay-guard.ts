export interface RotatingWebhookSecret {
  keyId: string;
  secret: string;
  expiresAtMs?: number | null;
}

export type RotationVerificationStatus =
  | "VALID_PRIMARY"
  | "VALID_ROTATION_GRACE"
  | "EXPIRED_LEGACY_SECRET"
  | "INVALID_SIGNATURE";

export interface RotationVerificationResult {
  valid: boolean;
  status: RotationVerificationStatus;
  matchedKeyId: string | null;
}

export type ReplaySaturationState = "NORMAL" | "HIGH_WATERMARK" | "SATURATED";

export interface ReplayBucketHealthReport {
  activeEntries: number;
  maxEntries: number;
  utilizationRatio: number;
  state: ReplaySaturationState;
}

/**
 * Evaluates a signature verification callback across an active primary secret
 * and time-bounded secondary rotation secrets, rejecting expired legacy keys.
 */
export function verifyWithRotationWindow(input: {
  verifySecret: (secret: string) => boolean;
  primarySecret: RotatingWebhookSecret;
  secondarySecrets?: readonly RotatingWebhookSecret[];
  nowMs?: number;
}): RotationVerificationResult {
  const nowMs = input.nowMs ?? Date.now();

  if (input.verifySecret(input.primarySecret.secret)) {
    return {
      valid: true,
      status: "VALID_PRIMARY",
      matchedKeyId: input.primarySecret.keyId,
    };
  }

  let expiredMatchKeyId: string | null = null;
  for (const sec of input.secondarySecrets ?? []) {
    if (!sec.secret) continue;
    if (input.verifySecret(sec.secret)) {
      const isExpired =
        typeof sec.expiresAtMs === "number" && nowMs > sec.expiresAtMs;
      if (!isExpired) {
        return {
          valid: true,
          status: "VALID_ROTATION_GRACE",
          matchedKeyId: sec.keyId,
        };
      }
      expiredMatchKeyId = sec.keyId;
    }
  }

  if (expiredMatchKeyId) {
    return {
      valid: false,
      status: "EXPIRED_LEGACY_SECRET",
      matchedKeyId: expiredMatchKeyId,
    };
  }

  return {
    valid: false,
    status: "INVALID_SIGNATURE",
    matchedKeyId: null,
  };
}

/**
 * Reports anti-replay nonce bucket utilization and saturation pressure.
 */
export function evaluateReplayBucketHealth(input: {
  activeEntries: number;
  maxEntries: number;
}): ReplayBucketHealthReport {
  const maxEntries = Math.max(1, Math.floor(input.maxEntries));
  const activeEntries = Math.max(0, Math.floor(input.activeEntries));
  const utilizationRatio = Number(Math.min(1, activeEntries / maxEntries).toFixed(4));

  let state: ReplaySaturationState = "NORMAL";
  if (utilizationRatio >= 0.95) {
    state = "SATURATED";
  } else if (utilizationRatio >= 0.75) {
    state = "HIGH_WATERMARK";
  }

  return {
    activeEntries,
    maxEntries,
    utilizationRatio,
    state,
  };
}
