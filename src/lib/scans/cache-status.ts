export interface ScanCacheStatsSummary {
  totalHunks?: number;
  cachedHunks?: number;
  scannedHunks?: number;
  cachedFiles?: number;
  scannedFiles?: number;
}
import {
  evaluateScanCacheInvalidation,
  type ScanCacheInvalidationDecision,
  type ScanCacheInvalidationInput,
} from "./cache-invalidation-matrix";

export type ScanCacheStatusLabel = "reused from cache" | "partial hunk cache hit" | "fresh scan";

export interface ScanCacheInfo {
  reusedFromCache: boolean;
  cacheStatus: ScanCacheStatusLabel | null;
  cacheStats: ScanCacheStatsSummary | null;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function parseCacheStats(value: unknown): ScanCacheStatsSummary | null {
  const rec = asRecord(value);
  if (!rec) return null;
  const stats: ScanCacheStatsSummary = {};
  for (const key of [
    "totalHunks",
    "cachedHunks",
    "scannedHunks",
    "cachedFiles",
    "scannedFiles",
  ] as const) {
    if (typeof rec[key] === "number" && Number.isFinite(rec[key])) {
      stats[key] = rec[key];
    }
  }
  return Object.keys(stats).length > 0 ? stats : null;
}

/**
 * Resolves a human-readable cache status label from full-cache reuse and hunk cache stats.
 */
export function resolveCacheStatusLabel(
  reusedFromCache: boolean,
  cacheStats?: ScanCacheStatsSummary | null,
): ScanCacheStatusLabel {
  if (reusedFromCache) {
    return "reused from cache";
  }
  if ((cacheStats?.cachedHunks ?? 0) > 0) {
    return "partial hunk cache hit";
  }
  return "fresh scan";
}

/**
 * Attaches cache reuse metadata onto a ScanResult `gateConfig` payload without
 * mutating the input object.
 */
export function attachScanCacheMetadata(
  gateConfig: object | null | undefined,
  info: {
    reusedFromCache: boolean;
    cacheStats?: ScanCacheStatsSummary | null;
  },
): Record<string, unknown> {
  const base = asRecord(gateConfig) ?? {};
  const parsedStats = parseCacheStats(info.cacheStats);
  return {
    ...base,
    reusedFromCache: info.reusedFromCache,
    cacheStatus: resolveCacheStatusLabel(info.reusedFromCache, parsedStats),
    ...(parsedStats ? { cacheStats: parsedStats } : {}),
  };
}

/**
 * Extracts whether a ScanResult record reused cached findings from its top-level
 * column, `gateConfig` metadata, or legacy `hunkHashes` records.
 */
export function extractScanCacheStatus(
  scan:
    | {
        reusedFromCache?: unknown;
        gateConfig?: unknown;
        hunkHashes?: unknown;
      }
    | null
    | undefined,
): ScanCacheInfo {
  if (!scan || typeof scan !== "object") {
    return { reusedFromCache: false, cacheStatus: null, cacheStats: null };
  }

  const gateConfig = asRecord(scan.gateConfig);
  const cacheStats = parseCacheStats(gateConfig?.cacheStats);
  const explicitStatus =
    gateConfig?.cacheStatus === "reused from cache" ||
    gateConfig?.cacheStatus === "partial hunk cache hit" ||
    gateConfig?.cacheStatus === "fresh scan"
      ? (gateConfig.cacheStatus as ScanCacheStatusLabel)
      : null;

  let reusedFromCache = false;
  if (typeof scan.reusedFromCache === "boolean") {
    reusedFromCache = scan.reusedFromCache;
  } else if (typeof gateConfig?.reusedFromCache === "boolean") {
    reusedFromCache = gateConfig.reusedFromCache;
  } else if (explicitStatus === "reused from cache") {
    reusedFromCache = true;
  } else if (Array.isArray(scan.hunkHashes) && scan.hunkHashes.length > 0) {
    reusedFromCache = scan.hunkHashes.every((entry) => asRecord(entry)?.cacheHit === true);
  }

  const cacheStatus =
    explicitStatus ??
    (reusedFromCache
      ? "reused from cache"
      : cacheStats && (cacheStats.cachedHunks ?? 0) > 0
        ? "partial hunk cache hit"
        : typeof scan.reusedFromCache === "boolean" ||
            typeof gateConfig?.reusedFromCache === "boolean"
          ? "fresh scan"
          : null);

  return { reusedFromCache, cacheStatus, cacheStats };
}

/**
 * Evaluates scan cache validity across rule catalog, config hashes, lockfile
 * diffs, and cache TTL.
 */
export function evaluateCacheValidity(
  input: ScanCacheInvalidationInput,
): ScanCacheInvalidationDecision {
  return evaluateScanCacheInvalidation(input);
}
