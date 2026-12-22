import { describe, expect, it } from "vitest";
import { evaluateCacheValidity } from "./cache-status";
import { compareScansWithDelta, type ComparableScanInput } from "./comparison";

function makeScan(
  id: string,
  findings: Array<{ id: string; fingerprint: string; severity: string }>,
): ComparableScanInput {
  return {
    id,
    createdAt: new Date("2026-12-22T00:00:00Z"),
    policyDecision: "PASS",
    riskScore: 0,
    scanType: "FULL",
    findings: findings.map((f) => ({
      id: f.id,
      type: "SAST",
      severity: f.severity,
      fileLocation: "src/app.ts",
      description: "Test finding",
      fingerprint: f.fingerprint,
    })),
  };
}

describe("cache-invalidation-matrix", () => {
  it("preserves cache hits when hashes and TTL are valid and busts on rule/config/TTL changes", () => {
    const nowMs = 1_700_000_000_000;
    const hit = evaluateCacheValidity({
      cachedRuleHash: "rule-v1",
      currentRuleHash: "rule-v1",
      cachedConfigHash: "cfg-v1",
      currentConfigHash: "cfg-v1",
      cachedAtMs: nowMs - 1000,
      ttlMs: 60_000,
      nowMs,
    });
    expect(hit.cacheValid).toBe(true);
    expect(hit.bustReasons).toEqual([]);
    expect(hit.recommendedCacheLabel).toBe("reused from cache");

    const busted = evaluateCacheValidity({
      cachedRuleHash: "rule-v1",
      currentRuleHash: "rule-v2",
      cachedConfigHash: "cfg-v1",
      currentConfigHash: "cfg-v2",
      lockfileChanged: true,
      cachedAtMs: nowMs - 120_000,
      ttlMs: 60_000,
      nowMs,
    });
    expect(busted.cacheValid).toBe(false);
    expect(busted.bustReasons).toEqual([
      "RULE_CATALOG_CHANGED",
      "CONFIG_CHANGED",
      "LOCKFILE_CHANGED",
      "TTL_EXPIRED",
    ]);
    expect(busted.recommendedCacheLabel).toBe("fresh scan");
  });

  it("classifies REGRESSED, IMPROVED, and UNCHANGED scan deltas via compareScansWithDelta", () => {
    const s1 = makeScan("s1", [{ id: "1", fingerprint: "fp-1", severity: "HIGH" }]);
    const s2 = makeScan("s2", [
      { id: "1", fingerprint: "fp-1", severity: "HIGH" },
      { id: "2", fingerprint: "fp-2", severity: "CRITICAL" },
    ]);

    const regressed = compareScansWithDelta(s1, s2);
    expect(regressed.delta.classification).toBe("REGRESSED");
    expect(regressed.delta.newCriticalOrHigh).toBe(1);

    const improved = compareScansWithDelta(s2, s1);
    expect(improved.delta.classification).toBe("IMPROVED");
    expect(improved.delta.fixedCriticalOrHigh).toBe(1);

    const unchanged = compareScansWithDelta(s1, s1);
    expect(unchanged.delta.classification).toBe("UNCHANGED");
  });
});
