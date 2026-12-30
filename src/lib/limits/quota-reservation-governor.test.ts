import { describe, expect, it } from "vitest";
import {
  TenantQuotaReservationLedger,
  evaluateMultiDimensionalQuota,
} from "./quota-reservation-governor";
import {
  evaluateInstallationMultiDimensionalQuota,
  reconcileTenantQuotaReservation,
} from "./tenant-quota";
import { allocateScanTokenBudget, reserveScanTokenBudget } from "./token-budget";

describe("quota-reservation-governor (#3374)", () => {
  it("prevents concurrent burst over-admission beyond maxConcurrency", () => {
    const ledger = new TenantQuotaReservationLedger();
    const base = {
      tenantId: "inst-burst",
      estimatedTokens: 2_000,
      maxConcurrency: 3,
      dailyScanLimit: 20,
      monthlyTokenLimit: 100_000,
      leaseTtlMs: 60_000,
      nowMs: 1_000_000,
    };

    const r1 = ledger.reserve(base);
    const r2 = ledger.reserve(base);
    const r3 = ledger.reserve(base);
    const r4 = ledger.reserve(base);

    expect(r1.accepted).toBe(true);
    expect(r2.accepted).toBe(true);
    expect(r3.accepted).toBe(true);
    expect(r4.accepted).toBe(false);
    expect(r4.decision).toBe("REJECTED_CONCURRENCY");
    expect(r4.activeInFlightScans).toBe(3);
  });

  it("allows bounded soft overage within gracePct and rejects beyond ceiling", () => {
    const ledger = new TenantQuotaReservationLedger();
    const grace = ledger.reserve({
      tenantId: "inst-grace",
      estimatedTokens: 8_000,
      committedMonthlyTokens: 98_000,
      maxConcurrency: 5,
      dailyScanLimit: 20,
      monthlyTokenLimit: 100_000,
      gracePct: 0.1,
      nowMs: 5_000,
    });

    expect(grace.accepted).toBe(true);
    expect(grace.decision).toBe("IN_GRACE_BAND");
    expect(grace.reservation?.inGraceBand).toBe(true);

    const overCeiling = ledger.reserve({
      tenantId: "inst-grace",
      estimatedTokens: 6_000,
      maxConcurrency: 5,
      dailyScanLimit: 20,
      monthlyTokenLimit: 100_000,
      gracePct: 0.1,
      nowMs: 5_100,
    });

    expect(overCeiling.accepted).toBe(false);
    expect(overCeiling.decision).toBe("REJECTED_MONTHLY_TOKENS");
  });

  it("refunds unused estimated tokens on commit and guarantees idempotent double-commit / release", () => {
    const ledger = new TenantQuotaReservationLedger();
    const res = ledger.reserve({
      tenantId: "inst-commit",
      estimatedTokens: 20_000,
      maxConcurrency: 2,
      dailyScanLimit: 10,
      monthlyTokenLimit: 30_000,
      nowMs: 10_000,
    });
    const id = res.reservation!.reservationId;

    const firstCommit = ledger.commit({
      reservationId: id,
      actualTokensUsed: 4_500,
      nowMs: 12_000,
    });
    expect(firstCommit.committed).toBe(true);
    expect(firstCommit.idempotentNoOp).toBe(false);
    expect(firstCommit.refundedTokens).toBe(15_500);
    expect(firstCommit.committedMonthlyTokens).toBe(4_500);

    const secondCommit = ledger.commit({ reservationId: id, actualTokensUsed: 9_999 });
    expect(secondCommit.committed).toBe(true);
    expect(secondCommit.idempotentNoOp).toBe(true);
    expect(secondCommit.committedMonthlyTokens).toBe(4_500);

    const releaseAfterCommit = ledger.release(id);
    expect(releaseAfterCommit.released).toBe(false);
    expect(releaseAfterCommit.idempotentNoOp).toBe(true);
    expect(ledger.getTenantSnapshot("inst-commit").committedDailyScans).toBe(1);
  });

  it("reaps crashed-worker reservations after leaseTtlMs to restore headroom", () => {
    const ledger = new TenantQuotaReservationLedger();
    const held = ledger.reserve({
      tenantId: "inst-crash",
      estimatedTokens: 5_000,
      maxConcurrency: 1,
      dailyScanLimit: 10,
      monthlyTokenLimit: 50_000,
      leaseTtlMs: 30_000,
      nowMs: 100_000,
    });
    expect(held.accepted).toBe(true);

    const blocked = ledger.reserve({
      tenantId: "inst-crash",
      estimatedTokens: 5_000,
      maxConcurrency: 1,
      dailyScanLimit: 10,
      monthlyTokenLimit: 50_000,
      leaseTtlMs: 30_000,
      nowMs: 115_000,
    });
    expect(blocked.accepted).toBe(false);

    const recovered = ledger.reserve({
      tenantId: "inst-crash",
      estimatedTokens: 5_000,
      maxConcurrency: 1,
      dailyScanLimit: 10,
      monthlyTokenLimit: 50_000,
      leaseTtlMs: 30_000,
      nowMs: 135_000,
    });
    expect(recovered.accepted).toBe(true);
    expect(ledger.getTenantSnapshot("inst-crash", 135_000).activeInFlightScans).toBe(1);
  });

  it("integrates runtime helpers in tenant-quota and token-budget modules", () => {
    const isolatedLedger = new TenantQuotaReservationLedger();
    const evalRes = evaluateInstallationMultiDimensionalQuota(
      {
        tenantId: "inst-rt",
        estimatedTokens: 12_000,
        maxConcurrency: 4,
        dailyScanLimit: 50,
        monthlyTokenLimit: 200_000,
        nowMs: 2_000,
      },
      isolatedLedger,
    );
    expect(evalRes.accepted).toBe(true);

    const commitRes = reconcileTenantQuotaReservation(
      { reservationId: evalRes.reservation!.reservationId, actualTokensUsed: 7_500, nowMs: 2_500 },
      isolatedLedger,
    );
    expect(commitRes.committed).toBe(true);
    expect(commitRes.refundedTokens).toBe(4_500);

    const budgetAlloc = allocateScanTokenBudget({
      files: [{ filePath: "src/auth/session.ts", estimatedTokens: 1_500 }],
      modelContextLimit: 16_000,
      remainingTenantBudget: 50_000,
    });
    const budgetReserve = reserveScanTokenBudget(
      {
        installationId: "inst-rt",
        allocationPlan: budgetAlloc,
        maxConcurrency: 4,
        dailyScanLimit: 50,
        monthlyTokenLimit: 200_000,
        committedMonthlyTokens: 7_500,
        nowMs: 3_000,
      },
      isolatedLedger,
    );
    expect(budgetReserve.accepted).toBe(true);
    expect(budgetReserve.reservation?.estimatedTokens).toBe(1_500);
    expect(
      evaluateMultiDimensionalQuota({
        tenantId: "inst-stateless",
        estimatedTokens: 500,
        maxConcurrency: 1,
        dailyScanLimit: 5,
        monthlyTokenLimit: 10_000,
      }).accepted,
    ).toBe(true);
  });
});
