/**
 * Tenant scan-quota enforcement & temporary admin override evaluator (#2867).
 */

export type TenantQuotaDecision =
  | "ALLOW"
  | "WARN_SOFT_LIMIT"
  | "BLOCK_QUOTA_EXCEEDED";

export interface TenantQuotaInput {
  used: number;
  limit: number;
  softWarningRatio?: number;
  overrideLimit?: number | null;
  overrideExpiresAtMs?: number | null;
  nowMs?: number;
}

export interface TenantQuotaEvaluation {
  decision: TenantQuotaDecision;
  allowed: boolean;
  effectiveLimit: number;
  used: number;
  remaining: number;
  percentUsed: number;
  overrideActive: boolean;
  overrideExpired: boolean;
  reason: string;
}

export function evaluateTenantQuota(
  input: TenantQuotaInput,
): TenantQuotaEvaluation {
  const nowMs = input.nowMs ?? Date.now();
  const used = Math.max(0, input.used);
  const baseLimit = Math.max(0, input.limit);
  const softRatio = Math.max(0.1, Math.min(0.99, input.softWarningRatio ?? 0.8));

  let overrideActive = false;
  let overrideExpired = false;
  let effectiveLimit = baseLimit;

  if (typeof input.overrideLimit === "number" && input.overrideLimit > baseLimit) {
    if (
      input.overrideExpiresAtMs === null ||
      input.overrideExpiresAtMs === undefined ||
      input.overrideExpiresAtMs > nowMs
    ) {
      overrideActive = true;
      effectiveLimit = input.overrideLimit;
    } else {
      overrideExpired = true;
    }
  }

  if (effectiveLimit <= 0) {
    return {
      decision: "BLOCK_QUOTA_EXCEEDED",
      allowed: false,
      effectiveLimit: 0,
      used,
      remaining: 0,
      percentUsed: 100,
      overrideActive,
      overrideExpired,
      reason: "Tenant quota is set to 0.",
    };
  }

  const remaining = Math.max(0, effectiveLimit - used);
  const ratio = used / effectiveLimit;
  const percentUsed = Math.round(ratio * 10000) / 100;

  if (ratio >= 1) {
    return {
      decision: "BLOCK_QUOTA_EXCEEDED",
      allowed: false,
      effectiveLimit,
      used,
      remaining: 0,
      percentUsed,
      overrideActive,
      overrideExpired,
      reason: overrideExpired
        ? "Tenant quota exceeded and temporary admin override has expired."
        : "Tenant monthly quota reached 100%.",
    };
  }

  if (ratio >= softRatio) {
    return {
      decision: "WARN_SOFT_LIMIT",
      allowed: true,
      effectiveLimit,
      used,
      remaining,
      percentUsed,
      overrideActive,
      overrideExpired,
      reason: `Tenant quota at ${percentUsed}% (soft warning threshold ${Math.round(softRatio * 100)}%).`,
    };
  }

  return {
    decision: "ALLOW",
    allowed: true,
    effectiveLimit,
    used,
    remaining,
    percentUsed,
    overrideActive,
    overrideExpired,
    reason: "Within tenant quota.",
  };
}

import {
  TenantQuotaReservationLedger,
  evaluateMultiDimensionalQuota,
  type CommitReservationInput,
  type CommitReservationResult,
  type MultiDimensionalQuotaInput,
  type ReserveQuotaResult,
} from "./quota-reservation-governor";

export type {
  CommitReservationInput,
  CommitReservationResult,
  MultiDimensionalQuotaInput,
  ReserveQuotaResult,
};

export const defaultTenantQuotaLedger = new TenantQuotaReservationLedger();

/**
 * Evaluates concurrency, daily scan quota, and monthly token budget atomically
 * against an active two-phase reservation ledger (#3374).
 */
export function evaluateInstallationMultiDimensionalQuota(
  input: MultiDimensionalQuotaInput,
  ledger: TenantQuotaReservationLedger = defaultTenantQuotaLedger,
): ReserveQuotaResult {
  return evaluateMultiDimensionalQuota(input, ledger);
}

/**
 * Commits or releases a previously allocated multi-dimensional quota lease (#3374).
 */
export function reconcileTenantQuotaReservation(
  input: CommitReservationInput & { released?: boolean },
  ledger: TenantQuotaReservationLedger = defaultTenantQuotaLedger,
): CommitReservationResult {
  if (input.released) {
    const releaseResult = ledger.release(input.reservationId, input.nowMs);
    const snapshot = releaseResult.reservation
      ? ledger.getTenantSnapshot(releaseResult.reservation.tenantId, input.nowMs)
      : undefined;
    return {
      committed: false,
      idempotentNoOp: releaseResult.idempotentNoOp,
      refundedTokens: releaseResult.reservation?.estimatedTokens ?? 0,
      overageTokens: 0,
      committedDailyScans: snapshot?.committedDailyScans ?? 0,
      committedMonthlyTokens: snapshot?.committedMonthlyTokens ?? 0,
      reservation: releaseResult.reservation,
      reason: releaseResult.reason,
    };
  }
  return ledger.commit(input);
}
