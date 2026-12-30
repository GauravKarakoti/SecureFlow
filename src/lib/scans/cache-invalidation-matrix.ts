import type { ScanCacheStatusLabel } from "./cache-status";
import type { ScanComparisonResult } from "./comparison";
import {
  evaluateCacheKeyTupleValidity,
  type CacheTupleValidityResult,
  type ScanEpochTuple,
} from "./invalidation-comparison-guard";

export type CacheBustReason =
  | "RULE_CATALOG_CHANGED"
  | "CONFIG_CHANGED"
  | "LOCKFILE_CHANGED"
  | "TTL_EXPIRED"
  | "MANUAL_FORCE";

export interface ScanCacheInvalidationInput {
  cachedRuleHash: string;
  currentRuleHash: string;
  cachedConfigHash: string;
  currentConfigHash: string;
  lockfileChanged?: boolean;
  cachedAtMs: number;
  ttlMs: number;
  nowMs?: number;
  forceRefresh?: boolean;
}

export interface ScanCacheInvalidationDecision {
  cacheValid: boolean;
  bustReasons: CacheBustReason[];
  recommendedCacheLabel: ScanCacheStatusLabel;
}

export type ScanDeltaClassification = "REGRESSED" | "IMPROVED" | "UNCHANGED";

export interface CrossScanDeltaReport {
  classification: ScanDeltaClassification;
  netFindingDelta: number;
  newCriticalOrHigh: number;
  fixedCriticalOrHigh: number;
}

/**
 * Evaluates whether a cached incremental scan remains valid across rule-catalog
 * versions, `.secureflow.json` configuration hashes, lockfile changes, and TTL.
 */
export function evaluateScanCacheInvalidation(
  input: ScanCacheInvalidationInput,
): ScanCacheInvalidationDecision {
  const bustReasons: CacheBustReason[] = [];

  if (input.forceRefresh) {
    bustReasons.push("MANUAL_FORCE");
  }
  if (input.cachedRuleHash !== input.currentRuleHash) {
    bustReasons.push("RULE_CATALOG_CHANGED");
  }
  if (input.cachedConfigHash !== input.currentConfigHash) {
    bustReasons.push("CONFIG_CHANGED");
  }
  if (input.lockfileChanged) {
    bustReasons.push("LOCKFILE_CHANGED");
  }

  const nowMs = input.nowMs ?? Date.now();
  const ageMs = Math.max(0, nowMs - input.cachedAtMs);
  if (ageMs > Math.max(0, input.ttlMs)) {
    bustReasons.push("TTL_EXPIRED");
  }

  const cacheValid = bustReasons.length === 0;
  return {
    cacheValid,
    bustReasons,
    recommendedCacheLabel: cacheValid ? "reused from cache" : "fresh scan",
  };
}

/**
 * Classifies a completed `compareScans()` result into REGRESSED, IMPROVED,
 * or UNCHANGED based on net-new vs. fixed findings and critical/high delta.
 */
export function classifyScanComparisonDelta(
  comparison: ScanComparisonResult,
): CrossScanDeltaReport {
  const { newCount, fixedCount, newSeverityCounts, fixedSeverityCounts } =
    comparison.summary;
  const newCriticalOrHigh = newSeverityCounts.CRITICAL + newSeverityCounts.HIGH;
  const fixedCriticalOrHigh = fixedSeverityCounts.CRITICAL + fixedSeverityCounts.HIGH;
  const netFindingDelta = newCount - fixedCount;

  let classification: ScanDeltaClassification = "UNCHANGED";
  if (newCriticalOrHigh > 0 || netFindingDelta > 0) {
    classification = "REGRESSED";
  } else if (fixedCount > 0 || netFindingDelta < 0) {
    classification = "IMPROVED";
  }

  return {
    classification,
    netFindingDelta,
    newCriticalOrHigh,
    fixedCriticalOrHigh,
  };
}

export function evaluateCacheTupleKeyValidity(
  cached: ScanEpochTuple,
  current: ScanEpochTuple,
): CacheTupleValidityResult {
  return evaluateCacheKeyTupleValidity(cached, current);
}
