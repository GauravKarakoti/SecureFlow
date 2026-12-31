import { describe, expect, it, beforeEach } from "vitest";
import {
  RepositoryIdentityRegistry,
  buildHealthCacheInvalidationKeys,
  mergeRenamedVelocitySeries,
} from "./rename-health-cache-sync";
import {
  __setClockForTests,
  invalidateRepositoryHealthCaches,
  readCachedRepoHealth,
  writeCachedRepoHealth,
} from "./health-cache";
import { computeHealthScoreAfterRename } from "./health-score";
import type { RepositoriesOverviewData } from "./types";

describe("rename-health-cache-sync (#3383)", () => {
  beforeEach(() => {
    __setClockForTests(() => 1_000_000);
  });

  it("tracks BigInt githubId renames/transfers and isolates reused abandoned slugs", () => {
    const registry = new RepositoryIdentityRegistry();
    const ghOld = BigInt("9007199254740993");

    const reg = registry.registerOrReconcile({
      githubId: ghOld,
      fullName: "LegacyOrg/billing-api",
      repositoryId: "repo-1",
    });
    expect(reg.transition).toBe("REGISTERED");

    const caseOnly = registry.registerOrReconcile({
      githubId: ghOld,
      fullName: "legacyorg/Billing-API",
    });
    expect(caseOnly.transition).toBe("CASE_RENAMED");

    const transfer = registry.registerOrReconcile({
      githubId: ghOld,
      fullName: "ModernOrg/core-billing",
      repositoryId: "repo-1",
      userIds: ["u-1"],
    });
    expect(transfer.transition).toBe("TRANSFERRED_ORG");
    expect(transfer.invalidationKeys).toContain("repo-health:gh:9007199254740993");
    expect(transfer.invalidationKeys).toContain("repo-health:slug:legacyorg/billing-api");
    expect(transfer.invalidationKeys).toContain("repo-health:slug:modernorg/core-billing");
    expect(transfer.invalidationKeys).toContain("repo-health:user:u-1");

    // A distinct githubId claiming the abandoned slug must NOT inherit old aliases or history
    const ghNew = BigInt("9007199254740999");
    const reused = registry.registerOrReconcile({
      githubId: ghNew,
      fullName: "LegacyOrg/billing-api",
    });
    expect(reused.reclaimedAliasFromGithubId).toBe("9007199254740993");
    expect(registry.resolveByFullName("LegacyOrg/billing-api")?.githubId).toBe("9007199254740999");
    expect(registry.resolveByGithubId(ghOld)?.aliases).not.toContain("legacyorg/billing-api");
  });

  it("merges pre- and post-rename velocity series cleanly without double counting", () => {
    const dayMs = 24 * 60 * 60 * 1000;
    const merged = mergeRenamedVelocitySeries(
      [
        { findingId: "f-1", resolvedDurationMs: 1 * dayMs },
        { findingId: "f-2", resolvedDurationMs: 5 * dayMs },
      ],
      [
        { findingId: "f-2", resolvedDurationMs: 5 * dayMs }, // duplicate overlap
        { findingId: "f-3", resolvedDurationMs: 10 * dayMs },
      ],
    );
    expect(merged.mergedRecords).toHaveLength(3);
    expect(merged.deduplicatedOverlapCount).toBe(1);
    expect(merged.medianResolveTimeMs).toBe(5 * dayMs);
  });

  it("evicts user overview health caches on rename and preserves MTTR penalty across renames", () => {
    const overview: RepositoriesOverviewData = {
      repositories: [
        {
          id: "repo-1",
          fullName: "oldorg/api",
          owner: "oldorg",
          hasScans: true,
          lastScanAt: "2026-12-01T00:00:00Z",
          openFindings: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
          blockedPrsLast30Days: 0,
          medianResolveTimeMs: 3600000,
          medianResolveTimeFormatted: "1.0h",
          healthScore: 100,
          healthTier: "EXCELLENT",
          trend: [],
          securityGrade: "A",
          gradeBreakdown: {
            grade: "A",
            score: 100,
            label: "Low Risk",
            baseScore: 100,
            totalDeductions: 0,
            openFindingCount: 0,
            bySeverity: {
              critical: { count: 0, penalty: 0 },
              high: { count: 0, penalty: 0 },
              medium: { count: 0, penalty: 0 },
              low: { count: 0, penalty: 0 },
              info: { count: 0, penalty: 0 },
            },
            byAge: { under7d: 0, days7To29: 0, days30To89: 0, days90Plus: 0 },
          },
        },
      ],
      totalConnected: 1,
      averageHealthScore: 100,
      totalOpenCritical: 0,
      totalOpenHigh: 0,
      totalBlockedPrs30Days: 0,
      cachedAt: 1_000_000,
    };

    writeCachedRepoHealth("user-1", overview);
    expect(readCachedRepoHealth("user-1")).not.toBeNull();

    const inv = invalidateRepositoryHealthCaches({
      repositoryId: "repo-1",
      githubId: 123456,
      previousFullName: "oldorg/api",
      currentFullName: "neworg/core-api",
    });
    expect(inv.evictedUserCaches).toEqual(["user-1"]);
    expect(readCachedRepoHealth("user-1")).toBeNull();

    const dayMs = 24 * 60 * 60 * 1000;
    const postRename = computeHealthScoreAfterRename({
      openFindings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      blockedPrsLast30Days: 0,
      hasScans: true,
      previousVelocitySeries: [{ findingId: "f-slow", resolvedDurationMs: 20 * dayMs }],
      currentVelocitySeries: [{ findingId: "f-slow2", resolvedDurationMs: 18 * dayMs }],
    });
    expect(postRename.resolveTimePenalty).toBe(10);
    expect(postRename.score).toBe(90);

    expect(
      buildHealthCacheInvalidationKeys({
        githubId: BigInt(42),
        currentFullName: "org/app",
      }),
    ).toContain("repo-health:gh:42");
  });
});
