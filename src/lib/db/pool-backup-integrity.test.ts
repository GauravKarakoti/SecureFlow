import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { evaluatePoolAdmissionByPriority } from "./pool-config";
import { verifyBackupManifestWithRootHash } from "./backup-pool-guard";
import { computeBackupManifestRootDigest } from "./pool-backup-integrity";

describe("pool-backup-integrity", () => {
  it("sheds background queries at soft saturation while reserving capacity for critical writes", () => {
    const env = { DB_POOL_MAX: "10" } as unknown as NodeJS.ProcessEnv;

    const bgShed = evaluatePoolAdmissionByPriority(
      { activeConnections: 8, waitingCount: 0 },
      "background",
      env,
    );
    expect(bgShed).toMatchObject({ action: "SHED_LOW_PRIORITY", admitted: false });

    const stdAdmit = evaluatePoolAdmissionByPriority(
      { activeConnections: 8, waitingCount: 0 },
      "standard",
      env,
    );
    expect(stdAdmit).toMatchObject({ action: "ADMIT", admitted: true });

    const circuitOpen = evaluatePoolAdmissionByPriority(
      { activeConnections: 9, waitingCount: 1 },
      "standard",
      env,
    );
    expect(circuitOpen).toMatchObject({ action: "CIRCUIT_OPEN", admitted: false });

    const criticalReserve = evaluatePoolAdmissionByPriority(
      { activeConnections: 9, waitingCount: 1 },
      "critical",
      env,
    );
    expect(criticalReserve).toMatchObject({ action: "CIRCUIT_OPEN", admitted: true });
  });

  it("verifies backup chunk checksums and root manifest digest", () => {
    const contentA = Buffer.from("users-table-dump");
    const shaA = createHash("sha256").update(contentA).digest("hex");
    const manifest = {
      manifestId: "bk-2026-12",
      schemaVersion: "2026.1",
      createdAt: "2026-12-27T00:00:00Z",
      chunks: [{ chunkId: "chunk-1", expectedSha256: shaA, actualContent: contentA }],
    };
    const rootDigest = computeBackupManifestRootDigest(manifest);

    const ok = verifyBackupManifestWithRootHash(manifest, rootDigest, {
      expectedSchemaVersion: "2026.1",
    });
    expect(ok.valid).toBe(true);
    expect(ok.rootDigestMatches).toBe(true);

    const tamperedRoot = verifyBackupManifestWithRootHash(manifest, "00".repeat(32), {
      expectedSchemaVersion: "2026.1",
    });
    expect(tamperedRoot.valid).toBe(false);
    expect(tamperedRoot.rootDigestMatches).toBe(false);
  });
});
