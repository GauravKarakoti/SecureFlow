import { describe, it, expect } from "vitest";
import {
  attachScanCacheMetadata,
  extractScanCacheStatus,
  resolveCacheStatusLabel,
} from "./cache-status";

describe("scan cache-status helpers (#2731)", () => {
  it("resolves human-readable cache labels for full, partial, and fresh scans", () => {
    expect(resolveCacheStatusLabel(true)).toBe("reused from cache");
    expect(resolveCacheStatusLabel(false, { cachedHunks: 2, totalHunks: 3 })).toBe(
      "partial hunk cache hit",
    );
    expect(resolveCacheStatusLabel(false, { cachedHunks: 0, totalHunks: 3 })).toBe("fresh scan");
    expect(resolveCacheStatusLabel(false)).toBe("fresh scan");
  });

  it("attaches cache metadata to gateConfig without mutating the input", () => {
    const original = { blockOn: "HIGH", reviewOn: "MEDIUM" };
    const enriched = attachScanCacheMetadata(original, {
      reusedFromCache: true,
      cacheStats: { totalHunks: 2, cachedHunks: 2, scannedHunks: 0 },
    });

    expect(original).toEqual({ blockOn: "HIGH", reviewOn: "MEDIUM" });
    expect(enriched).toEqual({
      blockOn: "HIGH",
      reviewOn: "MEDIUM",
      reusedFromCache: true,
      cacheStatus: "reused from cache",
      cacheStats: { totalHunks: 2, cachedHunks: 2, scannedHunks: 0 },
    });
  });

  it("extracts cached status from top-level column, gateConfig, or legacy hunkHashes", () => {
    expect(extractScanCacheStatus({ reusedFromCache: true })).toEqual({
      reusedFromCache: true,
      cacheStatus: "reused from cache",
      cacheStats: null,
    });

    expect(
      extractScanCacheStatus({
        gateConfig: {
          reusedFromCache: false,
          cacheStatus: "partial hunk cache hit",
          cacheStats: { cachedHunks: 1, totalHunks: 2 },
        },
      }),
    ).toEqual({
      reusedFromCache: false,
      cacheStatus: "partial hunk cache hit",
      cacheStats: { cachedHunks: 1, totalHunks: 2 },
    });

    expect(
      extractScanCacheStatus({
        hunkHashes: [{ cacheHit: true }, { cacheHit: true }],
      }),
    ).toEqual({
      reusedFromCache: true,
      cacheStatus: "reused from cache",
      cacheStats: null,
    });

    expect(extractScanCacheStatus(null)).toEqual({
      reusedFromCache: false,
      cacheStatus: null,
      cacheStats: null,
    });
  });
});
