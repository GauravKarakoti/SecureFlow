import { describe, expect, it } from "vitest";
import { allocateScanPhaseBudget, evaluateScanDegradation } from "./budget-planner";
import { planScanExecutionBudget } from "./scanEngine";

describe("Scan-Phase Timing Budget Allocator & Degradation Planner (#2326)", () => {
  it("allocates deterministic phase budgets summing to totalBudgetMs", () => {
    const alloc = allocateScanPhaseBudget({ totalBudgetMs: 30_000, fileCount: 25 });
    expect(
      alloc.persistenceReserveMs +
        alloc.precheckMs +
        alloc.deterministicMs +
        alloc.llmMs +
        alloc.enrichmentMs,
    ).toBe(30_000);
    expect(alloc.persistenceReserveMs).toBe(3_000);
    expect(alloc.llmMs).toBeGreaterThan(alloc.enrichmentMs);
  });

  it("transitions across FULL_PIPELINE, SKIP_ENRICHMENT, and DETERMINISTIC_ONLY as time elapses", () => {
    const alloc = allocateScanPhaseBudget({ totalBudgetMs: 20_000, fileCount: 10 });
    // Usable budget = 17_000ms

    const full = evaluateScanDegradation({ elapsedMs: 2_000, allocation: alloc });
    expect(full.mode).toBe("FULL_PIPELINE");
    expect(full.shouldRunLlmPhase).toBe(true);
    expect(full.shouldRunEnrichmentPhase).toBe(true);

    // 17_000 - 12_000 = 5_000ms left -> SKIP_ENRICHMENT
    const skipEnrich = evaluateScanDegradation({ elapsedMs: 12_000, allocation: alloc });
    expect(skipEnrich.mode).toBe("SKIP_ENRICHMENT");
    expect(skipEnrich.shouldRunLlmPhase).toBe(true);
    expect(skipEnrich.shouldRunEnrichmentPhase).toBe(false);

    // 17_000 - 15_000 = 2_000ms left -> DETERMINISTIC_ONLY
    const detOnly = evaluateScanDegradation({ elapsedMs: 15_000, allocation: alloc });
    expect(detOnly.mode).toBe("DETERMINISTIC_ONLY");
    expect(detOnly.shouldRunLlmPhase).toBe(false);
    expect(detOnly.shouldRunEnrichmentPhase).toBe(false);
  });

  it("integrates with scanEngine via planScanExecutionBudget", () => {
    const plan = planScanExecutionBudget(25_000, 40, 1_000);
    expect(plan.allocation.totalBudgetMs).toBe(25_000);
    expect(plan.degradation.mode).toBe("FULL_PIPELINE");
  });
});
