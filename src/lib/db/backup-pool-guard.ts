import { createHash } from "node:crypto";
import { computeBackupManifestRootDigest } from "./pool-backup-integrity";

export interface BackupChunkSpec {
  chunkId: string;
  expectedSha256: string;
  actualContent: Buffer | string;
}

export interface BackupManifest {
  manifestId: string;
  schemaVersion: string;
  createdAt: string;
  chunks: readonly BackupChunkSpec[];
}

export type ManifestFailureCode =
  | "EMPTY_MANIFEST"
  | "MISSING_METADATA"
  | "SCHEMA_VERSION_MISMATCH"
  | "CHUNK_CHECKSUM_MISMATCH";

export interface BackupManifestVerificationResult {
  valid: boolean;
  failureCodes: ManifestFailureCode[];
  corruptedChunkIds: string[];
  verifiedChunks: number;
}

export type PoolSaturationState = "HEALTHY" | "PRESSURE" | "SATURATED";

export interface PoolUtilizationSnapshot {
  activeConnections: number;
  waitingCount: number;
  maxConnections: number;
}

export interface PoolSaturationEvaluation {
  state: PoolSaturationState;
  utilizationRatio: number;
  headroom: number;
  admitWork: boolean;
  recommendedBackoffMs: number;
}

/**
 * Verifies backup manifest metadata, schema-version compatibility, and
 * SHA-256 chunk checksums prior to executing a database restore.
 */
export function verifyBackupManifestIntegrity(
  manifest: BackupManifest,
  options: { expectedSchemaVersion?: string } = {},
): BackupManifestVerificationResult {
  const failureCodes: ManifestFailureCode[] = [];
  const corruptedChunkIds: string[] = [];

  if (!manifest.manifestId?.trim() || !manifest.createdAt?.trim()) {
    failureCodes.push("MISSING_METADATA");
  }

  if (
    options.expectedSchemaVersion &&
    manifest.schemaVersion !== options.expectedSchemaVersion
  ) {
    failureCodes.push("SCHEMA_VERSION_MISMATCH");
  }

  if (!Array.isArray(manifest.chunks) || manifest.chunks.length === 0) {
    failureCodes.push("EMPTY_MANIFEST");
    return {
      valid: false,
      failureCodes,
      corruptedChunkIds,
      verifiedChunks: 0,
    };
  }

  let verifiedChunks = 0;
  for (const chunk of manifest.chunks) {
    const actualSha256 = createHash("sha256")
      .update(chunk.actualContent)
      .digest("hex");
    if (actualSha256.toLowerCase() !== chunk.expectedSha256.trim().toLowerCase()) {
      corruptedChunkIds.push(chunk.chunkId);
    } else {
      verifiedChunks += 1;
    }
  }

  if (corruptedChunkIds.length > 0) {
    failureCodes.push("CHUNK_CHECKSUM_MISMATCH");
  }

  return {
    valid: failureCodes.length === 0,
    failureCodes,
    corruptedChunkIds,
    verifiedChunks,
  };
}

/**
 * Evaluates live Postgres connection pool headroom and returns deterministic
 * admission and backoff advice under concurrency bursts.
 */
export function evaluatePoolSaturationGuard(
  snapshot: PoolUtilizationSnapshot,
): PoolSaturationEvaluation {
  const maxConn = Math.max(1, Math.floor(snapshot.maxConnections));
  const active = Math.max(0, Math.floor(snapshot.activeConnections));
  const waiting = Math.max(0, Math.floor(snapshot.waitingCount));
  const utilizationRatio = Number(Math.min(1, active / maxConn).toFixed(4));
  const headroom = Math.max(0, maxConn - active);

  if (utilizationRatio >= 0.9 || waiting >= maxConn) {
    return {
      state: "SATURATED",
      utilizationRatio,
      headroom,
      admitWork: false,
      recommendedBackoffMs: 500 + Math.min(2500, waiting * 100),
    };
  }

  if (utilizationRatio >= 0.7 || waiting > 0) {
    return {
      state: "PRESSURE",
      utilizationRatio,
      headroom,
      admitWork: true,
      recommendedBackoffMs: 100 + waiting * 50,
    };
  }

  return {
    state: "HEALTHY",
    utilizationRatio,
    headroom,
    admitWork: true,
    recommendedBackoffMs: 0,
  };
}

export function verifyBackupManifestWithRootHash(
  manifest: BackupManifest,
  expectedRootDigest: string,
  options: { expectedSchemaVersion?: string } = {},
): BackupManifestVerificationResult & {
  computedRootDigest: string;
  rootDigestMatches: boolean;
} {
  const base = verifyBackupManifestIntegrity(manifest, options);
  const computedRootDigest = computeBackupManifestRootDigest(manifest);
  const rootDigestMatches =
    computedRootDigest === expectedRootDigest.trim().toLowerCase();
  return {
    ...base,
    valid: base.valid && rootDigestMatches,
    computedRootDigest,
    rootDigestMatches,
  };
}
