import { describe, expect, it } from "vitest";
import {
  auditMultiStoreErasureCompleteness,
  createErasureTombstoneRegistry,
  doesRedisKeyBelongToErasedTenant,
} from "./tombstone-completeness-guard";
import {
  assertInstallationWriteNotTombstoned,
  auditInstallationErasureCompleteness,
  defaultErasureTombstoneRegistry,
} from "./installation-erasure";
import {
  buildPrivacyExportManifest,
  verifyExportManifestWithTombstonePolicy,
} from "./export-manifest";

describe("tombstone-completeness-guard (#3379)", () => {
  it("blocks writes to erased installations and avoids prefix collisions (inst:1 vs inst:10)", () => {
    const registry = createErasureTombstoneRegistry({ ttlMs: 60_000 });
    registry.recordErasureTombstone({
      installationId: "inst:1",
      repositoryIds: ["repo:101"],
      erasedAtMs: 1_000,
    });

    const blockedInst = registry.assertTenantWritePermitted({ installationId: "inst:1" }, 5_000);
    expect(blockedInst.allowed).toBe(false);
    expect(blockedInst.code).toBe("ERASED_TENANT_WRITE_BLOCKED");

    const blockedRepo = registry.assertTenantWritePermitted({ repositoryId: "repo:101" }, 5_000);
    expect(blockedRepo.allowed).toBe(false);

    const unrelated = registry.assertTenantWritePermitted({ installationId: "inst:10" }, 5_000);
    expect(unrelated.allowed).toBe(true);

    // Tombstone expires cleanly after TTL
    expect(registry.assertTenantWritePermitted({ installationId: "inst:1" }, 65_000).allowed).toBe(
      true,
    );
  });

  it("audits multi-store erasure completeness without false Redis prefix collisions", () => {
    expect(
      doesRedisKeyBelongToErasedTenant(
        "scan-cache:file:v1:inst:10:abc",
        "1",
        [],
        ["scan-cache:file:"],
      ),
    ).toBe(false);

    const clean = auditMultiStoreErasureCompleteness({
      installationId: "inst-1",
      repositoryIds: ["repo-1"],
      postgresRemainingCounts: { findings: 0, pullRequests: 0, repositories: 0 },
      residualRedisKeys: ["scan-cache:file:v1:inst:inst-10:keep", "webhook:delivery:other"],
    });
    expect(clean.status).toBe("COMPLETE");
    expect(clean.complete).toBe(true);

    const incomplete = auditMultiStoreErasureCompleteness({
      installationId: "inst-1",
      repositoryIds: ["repo-1"],
      postgresRemainingCounts: { findings: 2, repositories: 0 },
      residualRedisKeys: ["scan-cache:file:v1:inst:inst-1:leftover"],
    });
    expect(incomplete.status).toBe("INCOMPLETE");
    expect(incomplete.offendingStores).toEqual(["postgres", "redis"]);
    expect(incomplete.remainingPostgresEntities).toEqual({ findings: 2 });
    expect(incomplete.matchingRedisKeys).toHaveLength(1);

    const redisOutage = auditMultiStoreErasureCompleteness({
      installationId: "inst-1",
      postgresRemainingCounts: { findings: 0 },
      residualRedisKeys: [],
      redisCheckFailed: true,
    });
    expect(redisOutage.complete).toBe(false);
    expect(redisOutage.offendingStores).toContain("redis");
  });

  it("integrates tombstone and completeness guards into installation-erasure and export-manifest", () => {
    const isolatedRegistry = createErasureTombstoneRegistry();
    isolatedRegistry.recordErasureTombstone({
      installationId: "inst-erased",
      repositoryIds: ["repo-erased"],
      erasedAtMs: 1_000,
    });

    const writeCheck = assertInstallationWriteNotTombstoned(
      { installationId: "inst-erased" },
      isolatedRegistry,
      2_000,
    );
    expect(writeCheck.allowed).toBe(false);

    const manifest = buildPrivacyExportManifest({
      repositories: [{ id: "repo-erased" }],
      findings: [],
    });
    const exportDenied = verifyExportManifestWithTombstonePolicy(manifest, {
      installationId: "inst-erased",
      tombstoneRegistry: isolatedRegistry,
      nowMs: 2_000,
    });
    expect(exportDenied.allowed).toBe(false);
    expect(exportDenied.code).toBe("ERASED_TENANT_EXPORT_BLOCKED");

    const audit = auditInstallationErasureCompleteness({
      installationId: "inst-erased",
      postgresRemainingCounts: { findings: 0 },
      residualRedisKeys: [],
    });
    expect(audit.complete).toBe(true);
    expect(defaultErasureTombstoneRegistry).toBeDefined();
  });
});
