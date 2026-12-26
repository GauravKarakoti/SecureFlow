import crypto from "node:crypto";

export type BindingAnomalyAction = "ALLOW" | "STEP_UP_MFA" | "REVOKE_SESSION";

export interface SessionBindingEvaluation {
  action: BindingAnomalyAction;
  riskScore: number;
  impossibleTravel: boolean;
  reasons: string[];
}

export interface CascadeRevocationReceipt {
  receiptId: string;
  userDigest: string;
  revokedSessionIds: string[];
  revokedAtMs: number;
  proofDigest: string;
}

export function hashPrivacyIdentifier(rawId: string, salt = "sf-gdpr-privacy"): string {
  return crypto.createHash("sha256").update(`${salt}:${rawId}`, "utf8").digest("hex");
}

export function evaluateSessionBindingAnomaly(input: {
  uaMismatch: boolean;
  subnetJump: boolean;
  distanceKm?: number;
  elapsedMinutes?: number;
  maxTravelSpeedKmh?: number;
}): SessionBindingEvaluation {
  const reasons: string[] = [];
  let riskScore = 0;

  if (input.uaMismatch) {
    riskScore += 45;
    reasons.push("UA_FAMILY_MISMATCH");
  }
  if (input.subnetJump) {
    riskScore += 30;
    reasons.push("SUBNET_JUMP");
  }

  let impossibleTravel = false;
  if (
    typeof input.distanceKm === "number" &&
    typeof input.elapsedMinutes === "number" &&
    input.elapsedMinutes > 0
  ) {
    const speedKmh = input.distanceKm / (input.elapsedMinutes / 60);
    const maxSpeed = input.maxTravelSpeedKmh ?? 900;
    if (speedKmh > maxSpeed) {
      impossibleTravel = true;
      riskScore += 60;
      reasons.push("IMPOSSIBLE_TRAVEL_VELOCITY");
    }
  }

  const capped = Math.min(100, riskScore);
  let action: BindingAnomalyAction = "ALLOW";
  if (capped >= 75 || impossibleTravel) {
    action = "REVOKE_SESSION";
  } else if (capped >= 40) {
    action = "STEP_UP_MFA";
  }

  return {
    action,
    riskScore: capped,
    impossibleTravel,
    reasons,
  };
}

export function generateCascadeRevocationReceipt(
  userId: string,
  revokedSessionIds: readonly string[],
  revokedAtMs = Date.now(),
): CascadeRevocationReceipt {
  const userDigest = hashPrivacyIdentifier(userId);
  const sortedIds = [...new Set(revokedSessionIds)].sort((a, b) => a.localeCompare(b));
  const payload = JSON.stringify({ userDigest, revokedSessionIds: sortedIds, revokedAtMs });
  const proofDigest = crypto.createHash("sha256").update(payload, "utf8").digest("hex");

  return {
    receiptId: `rev_${proofDigest.slice(0, 16)}`,
    userDigest,
    revokedSessionIds: sortedIds,
    revokedAtMs,
    proofDigest,
  };
}

export function verifyCascadeRevocationReceipt(
  receipt: CascadeRevocationReceipt,
): boolean {
  const sortedIds = [...new Set(receipt.revokedSessionIds)].sort((a, b) => a.localeCompare(b));
  const payload = JSON.stringify({
    userDigest: receipt.userDigest,
    revokedSessionIds: sortedIds,
    revokedAtMs: receipt.revokedAtMs,
  });
  const expected = crypto.createHash("sha256").update(payload, "utf8").digest("hex");
  const bufA = Buffer.from(receipt.proofDigest, "utf8");
  const bufB = Buffer.from(expected, "utf8");
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}
