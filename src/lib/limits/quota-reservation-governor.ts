export type ReservationDecision =
  | "RESERVED"
  | "IN_GRACE_BAND"
  | "REJECTED_CONCURRENCY"
  | "REJECTED_DAILY_QUOTA"
  | "REJECTED_MONTHLY_TOKENS";

export type QuotaReservationStatus = "ACTIVE" | "COMMITTED" | "RELEASED" | "EXPIRED";

export interface MultiDimensionalQuotaInput {
  tenantId: string;
  requestedScans?: number;
  estimatedTokens: number;
  maxConcurrency: number;
  dailyScanLimit: number;
  monthlyTokenLimit: number;
  committedDailyScans?: number;
  committedMonthlyTokens?: number;
  gracePct?: number;
  leaseTtlMs?: number;
  nowMs?: number;
}

export interface QuotaReservationRecord {
  reservationId: string;
  tenantId: string;
  scansReserved: number;
  estimatedTokens: number;
  status: QuotaReservationStatus;
  inGraceBand: boolean;
  createdAtMs: number;
  expiresAtMs: number;
  actualTokensUsed?: number;
  committedAtMs?: number;
  releasedAtMs?: number;
}

export interface ReserveQuotaResult {
  accepted: boolean;
  decision: ReservationDecision;
  reservation?: QuotaReservationRecord;
  activeInFlightScans: number;
  activeReservedTokens: number;
  projectedDailyScans: number;
  projectedMonthlyTokens: number;
  hardDailyCeiling: number;
  hardTokenCeiling: number;
  reason: string;
}

export interface CommitReservationInput {
  reservationId: string;
  actualTokensUsed: number;
  nowMs?: number;
}

export interface CommitReservationResult {
  committed: boolean;
  idempotentNoOp: boolean;
  refundedTokens: number;
  overageTokens: number;
  committedDailyScans: number;
  committedMonthlyTokens: number;
  reservation?: QuotaReservationRecord;
  reason: string;
}

export interface ReleaseReservationResult {
  released: boolean;
  idempotentNoOp: boolean;
  reservation?: QuotaReservationRecord;
  reason: string;
}

export interface ReapExpiredReservationsResult {
  expiredCount: number;
  reclaimedScans: number;
  reclaimedTokens: number;
  expiredReservationIds: string[];
}

export interface TenantReservationSnapshot {
  tenantId: string;
  activeInFlightScans: number;
  activeReservedTokens: number;
  committedDailyScans: number;
  committedMonthlyTokens: number;
  activeReservationIds: string[];
}

interface TenantLedgerState {
  committedDailyScans: number;
  committedMonthlyTokens: number;
  activeReservationIds: Set<string>;
}

const DEFAULT_GRACE_PCT = 0.1;
const DEFAULT_LEASE_TTL_MS = 5 * 60 * 1000;

function sanitizeNonNegativeInt(value: number | undefined, fallback = 0): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(0, Math.round(value));
}

function clampGracePct(value: number | undefined): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return DEFAULT_GRACE_PCT;
  }
  return Math.min(1, Math.max(0, value));
}

/**
 * Atomic in-memory two-phase reservation ledger coupling concurrent scan slots,
 * daily scan quotas, and monthly token budgets with bounded grace allowances and
 * lease TTL expiration so crashed workers do not leak quota permanently.
 */
export class TenantQuotaReservationLedger {
  private readonly tenants = new Map<string, TenantLedgerState>();
  private readonly reservations = new Map<string, QuotaReservationRecord>();
  private sequence = 0;

  private getOrCreateTenantState(tenantId: string): TenantLedgerState {
    let state = this.tenants.get(tenantId);
    if (!state) {
      state = {
        committedDailyScans: 0,
        committedMonthlyTokens: 0,
        activeReservationIds: new Set<string>(),
      };
      this.tenants.set(tenantId, state);
    }
    return state;
  }

  private summarizeActive(tenantId: string): {
    activeInFlightScans: number;
    activeReservedTokens: number;
  } {
    const state = this.tenants.get(tenantId);
    if (!state) {
      return { activeInFlightScans: 0, activeReservedTokens: 0 };
    }

    let activeInFlightScans = 0;
    let activeReservedTokens = 0;
    for (const id of state.activeReservationIds) {
      const rec = this.reservations.get(id);
      if (rec && rec.status === "ACTIVE") {
        activeInFlightScans += rec.scansReserved;
        activeReservedTokens += rec.estimatedTokens;
      }
    }
    return { activeInFlightScans, activeReservedTokens };
  }

  /**
   * Transitions expired ACTIVE reservations to EXPIRED and reclaims their scan
   * and token holds so dead workers cannot exhaust tenant headroom.
   */
  reapExpiredReservations(nowMs = Date.now()): ReapExpiredReservationsResult {
    const currentNow = Number.isFinite(nowMs) ? nowMs : Date.now();
    const expiredReservationIds: string[] = [];
    let reclaimedScans = 0;
    let reclaimedTokens = 0;

    for (const rec of this.reservations.values()) {
      if (rec.status !== "ACTIVE" || currentNow < rec.expiresAtMs) {
        continue;
      }

      rec.status = "EXPIRED";
      rec.releasedAtMs = currentNow;
      expiredReservationIds.push(rec.reservationId);
      reclaimedScans += rec.scansReserved;
      reclaimedTokens += rec.estimatedTokens;

      const state = this.tenants.get(rec.tenantId);
      state?.activeReservationIds.delete(rec.reservationId);
    }

    return {
      expiredCount: expiredReservationIds.length,
      reclaimedScans,
      reclaimedTokens,
      expiredReservationIds,
    };
  }

  /**
   * Atomically validates concurrency, daily scans, and monthly token ceilings
   * (including active in-flight holds) and allocates a leased reservation.
   */
  reserve(input: MultiDimensionalQuotaInput): ReserveQuotaResult {
    const nowMs =
      typeof input.nowMs === "number" && Number.isFinite(input.nowMs) ? input.nowMs : Date.now();
    const tenantId = input.tenantId.trim();

    this.reapExpiredReservations(nowMs);

    const state = this.getOrCreateTenantState(tenantId);
    if (
      typeof input.committedDailyScans === "number" &&
      Number.isFinite(input.committedDailyScans)
    ) {
      state.committedDailyScans = Math.max(
        state.committedDailyScans,
        sanitizeNonNegativeInt(input.committedDailyScans),
      );
    }
    if (
      typeof input.committedMonthlyTokens === "number" &&
      Number.isFinite(input.committedMonthlyTokens)
    ) {
      state.committedMonthlyTokens = Math.max(
        state.committedMonthlyTokens,
        sanitizeNonNegativeInt(input.committedMonthlyTokens),
      );
    }

    const requestedScans = Math.max(1, sanitizeNonNegativeInt(input.requestedScans, 1));
    const estimatedTokens = sanitizeNonNegativeInt(input.estimatedTokens, 0);
    const maxConcurrency = sanitizeNonNegativeInt(input.maxConcurrency, 0);
    const dailyScanLimit = sanitizeNonNegativeInt(input.dailyScanLimit, 0);
    const monthlyTokenLimit = sanitizeNonNegativeInt(input.monthlyTokenLimit, 0);
    const gracePct = clampGracePct(input.gracePct);
    const leaseTtlMs = Math.max(1, sanitizeNonNegativeInt(input.leaseTtlMs, DEFAULT_LEASE_TTL_MS));

    const { activeInFlightScans, activeReservedTokens } = this.summarizeActive(tenantId);
    const hardDailyCeiling = Math.floor(dailyScanLimit * (1 + gracePct));
    const hardTokenCeiling = Math.floor(monthlyTokenLimit * (1 + gracePct));

    const projectedConcurrency = activeInFlightScans + requestedScans;
    const projectedDailyScans = state.committedDailyScans + activeInFlightScans + requestedScans;
    const projectedMonthlyTokens =
      state.committedMonthlyTokens + activeReservedTokens + estimatedTokens;

    if (!tenantId || maxConcurrency <= 0 || projectedConcurrency > maxConcurrency) {
      return {
        accepted: false,
        decision: "REJECTED_CONCURRENCY",
        activeInFlightScans,
        activeReservedTokens,
        projectedDailyScans,
        projectedMonthlyTokens,
        hardDailyCeiling,
        hardTokenCeiling,
        reason: `Concurrent scan limit reached (${activeInFlightScans}/${maxConcurrency} active slots).`,
      };
    }

    if (dailyScanLimit <= 0 || projectedDailyScans > hardDailyCeiling) {
      return {
        accepted: false,
        decision: "REJECTED_DAILY_QUOTA",
        activeInFlightScans,
        activeReservedTokens,
        projectedDailyScans,
        projectedMonthlyTokens,
        hardDailyCeiling,
        hardTokenCeiling,
        reason: `Projected daily scans (${projectedDailyScans}) exceed hard grace ceiling (${hardDailyCeiling}).`,
      };
    }

    if (
      (monthlyTokenLimit <= 0 && estimatedTokens > 0) ||
      projectedMonthlyTokens > hardTokenCeiling
    ) {
      return {
        accepted: false,
        decision: "REJECTED_MONTHLY_TOKENS",
        activeInFlightScans,
        activeReservedTokens,
        projectedDailyScans,
        projectedMonthlyTokens,
        hardDailyCeiling,
        hardTokenCeiling,
        reason: `Projected monthly tokens (${projectedMonthlyTokens}) exceed hard grace ceiling (${hardTokenCeiling}).`,
      };
    }

    const inGraceBand =
      projectedDailyScans > dailyScanLimit || projectedMonthlyTokens > monthlyTokenLimit;
    const decision: ReservationDecision = inGraceBand ? "IN_GRACE_BAND" : "RESERVED";

    this.sequence += 1;
    const reservationId = `qres_${tenantId}_${this.sequence}`;
    const record: QuotaReservationRecord = {
      reservationId,
      tenantId,
      scansReserved: requestedScans,
      estimatedTokens,
      status: "ACTIVE",
      inGraceBand,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + leaseTtlMs,
    };

    this.reservations.set(reservationId, record);
    state.activeReservationIds.add(reservationId);

    return {
      accepted: true,
      decision,
      reservation: { ...record },
      activeInFlightScans: activeInFlightScans + requestedScans,
      activeReservedTokens: activeReservedTokens + estimatedTokens,
      projectedDailyScans,
      projectedMonthlyTokens,
      hardDailyCeiling,
      hardTokenCeiling,
      reason: inGraceBand
        ? "Reservation admitted within soft overage grace band."
        : "Reservation admitted within nominal quota bounds.",
    };
  }

  /**
   * Reconciles estimated token reservation with actual consumption, refunding any
   * unused estimate back into tenant monthly token availability immediately.
   */
  commit(input: CommitReservationInput): CommitReservationResult {
    const rec = this.reservations.get(input.reservationId);
    if (!rec) {
      return {
        committed: false,
        idempotentNoOp: false,
        refundedTokens: 0,
        overageTokens: 0,
        committedDailyScans: 0,
        committedMonthlyTokens: 0,
        reason: `Unknown reservation id '${input.reservationId}'.`,
      };
    }

    const state = this.getOrCreateTenantState(rec.tenantId);

    if (rec.status === "COMMITTED") {
      return {
        committed: true,
        idempotentNoOp: true,
        refundedTokens: 0,
        overageTokens: 0,
        committedDailyScans: state.committedDailyScans,
        committedMonthlyTokens: state.committedMonthlyTokens,
        reservation: { ...rec },
        reason: "Reservation was already committed; idempotent no-op.",
      };
    }

    if (rec.status !== "ACTIVE") {
      return {
        committed: false,
        idempotentNoOp: true,
        refundedTokens: 0,
        overageTokens: 0,
        committedDailyScans: state.committedDailyScans,
        committedMonthlyTokens: state.committedMonthlyTokens,
        reservation: { ...rec },
        reason: `Reservation is '${rec.status}' and cannot be committed.`,
      };
    }

    const actualTokensUsed = sanitizeNonNegativeInt(input.actualTokensUsed, 0);
    const refundedTokens = Math.max(0, rec.estimatedTokens - actualTokensUsed);
    const overageTokens = Math.max(0, actualTokensUsed - rec.estimatedTokens);

    rec.status = "COMMITTED";
    rec.actualTokensUsed = actualTokensUsed;
    rec.committedAtMs =
      typeof input.nowMs === "number" && Number.isFinite(input.nowMs) ? input.nowMs : Date.now();

    state.activeReservationIds.delete(rec.reservationId);
    state.committedDailyScans += rec.scansReserved;
    state.committedMonthlyTokens += actualTokensUsed;

    return {
      committed: true,
      idempotentNoOp: false,
      refundedTokens,
      overageTokens,
      committedDailyScans: state.committedDailyScans,
      committedMonthlyTokens: state.committedMonthlyTokens,
      reservation: { ...rec },
      reason: "Reservation committed and token delta reconciled.",
    };
  }

  /**
   * Releases an active reservation on cancellation/failure before completion.
   * Releasing after commit or expiry is an idempotent no-op.
   */
  release(reservationId: string, nowMs = Date.now()): ReleaseReservationResult {
    const rec = this.reservations.get(reservationId);
    if (!rec) {
      return {
        released: false,
        idempotentNoOp: true,
        reason: `Unknown reservation id '${reservationId}'.`,
      };
    }

    if (rec.status !== "ACTIVE") {
      return {
        released: false,
        idempotentNoOp: true,
        reservation: { ...rec },
        reason: `Reservation is already '${rec.status}'; release ignored cleanly.`,
      };
    }

    rec.status = "RELEASED";
    rec.releasedAtMs = Number.isFinite(nowMs) ? nowMs : Date.now();
    this.tenants.get(rec.tenantId)?.activeReservationIds.delete(rec.reservationId);

    return {
      released: true,
      idempotentNoOp: false,
      reservation: { ...rec },
      reason: "Active quota reservation released.",
    };
  }

  getTenantSnapshot(tenantId: string, nowMs = Date.now()): TenantReservationSnapshot {
    this.reapExpiredReservations(nowMs);
    const normalizedId = tenantId.trim();
    const state = this.tenants.get(normalizedId);
    const { activeInFlightScans, activeReservedTokens } = this.summarizeActive(normalizedId);

    return {
      tenantId: normalizedId,
      activeInFlightScans,
      activeReservedTokens,
      committedDailyScans: state?.committedDailyScans ?? 0,
      committedMonthlyTokens: state?.committedMonthlyTokens ?? 0,
      activeReservationIds: state ? Array.from(state.activeReservationIds) : [],
    };
  }

  reset(): void {
    this.tenants.clear();
    this.reservations.clear();
    this.sequence = 0;
  }
}

export function evaluateMultiDimensionalQuota(
  input: MultiDimensionalQuotaInput,
  ledger: TenantQuotaReservationLedger = new TenantQuotaReservationLedger(),
): ReserveQuotaResult {
  return ledger.reserve(input);
}
