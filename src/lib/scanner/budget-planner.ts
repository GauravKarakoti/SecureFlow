/**
 * Deterministic Scan-Phase Timing Budget Allocator & Graceful Degradation Planner (#2326)
 */

import {
  estimateTokenCount,
  packDiffHunksWithinBudget,
  scoreHunkSecurityRelevance,
  type DiffHunkInput,
  type TokenPackResult,
} from "./token-packer";

export {
  estimateTokenCount,
  packDiffHunksWithinBudget,
  scoreHunkSecurityRelevance,
};
export type { DiffHunkInput, TokenPackResult };

export type ScanDegradationMode = "FULL_PIPELINE" | "SKIP_ENRICHMENT" | "DETERMINISTIC_ONLY";

export interface ScanBudgetAllocation {
  totalBudgetMs: number;
  persistenceReserveMs: number;
  precheckMs: number;
  deterministicMs: number;
  llmMs: number;
  enrichmentMs: number;
}

export interface ScanDegradationDecision {
  mode: ScanDegradationMode;
  remainingMs: number;
  shouldRunLlmPhase: boolean;
  shouldRunEnrichmentPhase: boolean;
  reason: string;
}

const DEFAULT_PERSISTENCE_RESERVE_MS = 3_000;
const MIN_LLM_PHASE_MS = 4_000;
const MIN_ENRICHMENT_PHASE_MS = 2_500;

/**
 * Allocate per-phase timing budgets from total job budget and PR complexity.
 */
export function allocateScanPhaseBudget(input: {
  totalBudgetMs: number;
  fileCount: number;
  persistenceReserveMs?: number;
}): ScanBudgetAllocation {
  const totalBudgetMs = Math.max(2_000, Math.floor(input.totalBudgetMs));
  const persistenceReserveMs = Math.min(
    Math.floor(totalBudgetMs * 0.2),
    Math.max(500, input.persistenceReserveMs ?? DEFAULT_PERSISTENCE_RESERVE_MS),
  );
  const usableMs = Math.max(1_000, totalBudgetMs - persistenceReserveMs);

  // Larger PRs get slightly higher deterministic share
  const fileWeight = Math.min(0.2, Math.max(0, input.fileCount / 500));
  const precheckMs = Math.round(usableMs * 0.1);
  const deterministicMs = Math.round(usableMs * (0.2 + fileWeight));
  const remainingForAi = Math.max(0, usableMs - precheckMs - deterministicMs);
  const llmMs = Math.round(remainingForAi * 0.7);
  const enrichmentMs = Math.max(0, remainingForAi - llmMs);

  return {
    totalBudgetMs,
    persistenceReserveMs,
    precheckMs,
    deterministicMs,
    llmMs,
    enrichmentMs,
  };
}

/**
 * Evaluate remaining job time and decide whether to degrade optional AI phases.
 */
export function evaluateScanDegradation(input: {
  elapsedMs: number;
  allocation: ScanBudgetAllocation;
}): ScanDegradationDecision {
  const remainingMs = Math.max(
    0,
    input.allocation.totalBudgetMs -
      input.allocation.persistenceReserveMs -
      Math.max(0, input.elapsedMs),
  );

  if (remainingMs < MIN_LLM_PHASE_MS) {
    return {
      mode: "DETERMINISTIC_ONLY",
      remainingMs,
      shouldRunLlmPhase: false,
      shouldRunEnrichmentPhase: false,
      reason: `Remaining usable budget (${remainingMs}ms) is below LLM floor (${MIN_LLM_PHASE_MS}ms); falling back to deterministic findings.`,
    };
  }

  if (remainingMs < MIN_LLM_PHASE_MS + MIN_ENRICHMENT_PHASE_MS) {
    return {
      mode: "SKIP_ENRICHMENT",
      remainingMs,
      shouldRunLlmPhase: true,
      shouldRunEnrichmentPhase: false,
      reason: `Remaining usable budget (${remainingMs}ms) allows LLM scan but skips optional enrichment.`,
    };
  }

  return {
    mode: "FULL_PIPELINE",
    remainingMs,
    shouldRunLlmPhase: true,
    shouldRunEnrichmentPhase: true,
    reason: "Sufficient budget remaining for full scan pipeline.",
  };
}

/**
 * Pack diff hunks within the LLM token budget for a planned scan phase (#2696).
 */
export function planLlmTokenBudget(input: {
  allocation: ScanBudgetAllocation;
  hunks: DiffHunkInput[];
  maxTokens: number;
  reserveTokens?: number;
}): TokenPackResult {
  if (input.allocation.llmMs <= 0) {
    return packDiffHunksWithinBudget(input.hunks, {
      maxTokens: 0,
      reserveTokens: 0,
    });
  }
  return packDiffHunksWithinBudget(input.hunks, {
    maxTokens: input.maxTokens,
    reserveTokens: input.reserveTokens,
  });
}
