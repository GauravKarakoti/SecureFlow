import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  evaluatePoolSaturationGuard,
  verifyBackupManifestIntegrity,
} from "./backup-pool-guard";
import { verifyRestoreManifestPrecheck } from "./backup";
import { checkPoolSaturation } from "./pool-config";

function sha256(val: string): string {
  return createHash("sha256").update(val).digest("hex");
}

describe("backup-pool-guard", () => {
  it("verifies valid backup manifests and rejects corrupted chunks or schema mismatches", () => {
    const valid = verifyRestoreManifestPrecheck(
      {
        manifestId: "bk-001",
        schemaVersion: "2026.12",
        createdAt: "2026-12-20T00:00:00Z",
        chunks: [
          { chunkId: "c1", expectedSha256: sha256("table-a"), actualContent: "table-a" },
          { chunkId: "c2", expectedSha256: sha256("table-b"), actualContent: "table-b" },
        ],
      },
      { expectedSchemaVersion: "2026.12" },
    );
    expect(valid.valid).toBe(true);
    expect(valid.verifiedChunks).toBe(2);

    const tampered = verifyBackupManifestIntegrity(
      {
        manifestId: "bk-002",
        schemaVersion: "2025.01",
        createdAt: "2026-12-20T00:00:00Z",
        chunks: [
          { chunkId: "c1", expectedSha256: sha256("table-a"), actualContent: "corrupted" },
        ],
      },
      { expectedSchemaVersion: "2026.12" },
    );
    expect(tampered.valid).toBe(false);
    expect(tampered.failureCodes).toContain("SCHEMA_VERSION_MISMATCH");
    expect(tampered.failureCodes).toContain("CHUNK_CHECKSUM_MISMATCH");
    expect(tampered.corruptedChunkIds).toEqual(["c1"]);
  });

  it("classifies HEALTHY, PRESSURE, and SATURATED pool states and wires into pool-config", () => {
    expect(
      evaluatePoolSaturationGuard({ activeConnections: 3, waitingCount: 0, maxConnections: 10 }),
    ).toMatchObject({ state: "HEALTHY", admitWork: true, headroom: 7, recommendedBackoffMs: 0 });

    expect(
      evaluatePoolSaturationGuard({ activeConnections: 7, waitingCount: 1, maxConnections: 10 }),
    ).toMatchObject({ state: "PRESSURE", admitWork: true, headroom: 3 });

    const saturated = checkPoolSaturation(
      { activeConnections: 9, waitingCount: 4 },
      { NODE_ENV: "test", DB_POOL_MAX: "10" },
    );
    expect(saturated.state).toBe("SATURATED");
    expect(saturated.admitWork).toBe(false);
    expect(saturated.recommendedBackoffMs).toBeGreaterThan(0);
  });
});
