import { createHash } from "node:crypto";
import type { BackupManifest } from "./backup-pool-guard";

export type QueryPriority = "critical" | "standard" | "background";
export type PoolAdmissionAction = "ADMIT" | "SHED_LOW_PRIORITY" | "CIRCUIT_OPEN";

export interface PoolAdmissionDecision {
  action: PoolAdmissionAction;
  utilizationRatio: number;
  admitted: boolean;
}

export function evaluatePoolAdmission(
  snapshot: { activeConnections: number; waitingCount: number; maxConnections: number },
  priority: QueryPriority,
  thresholds: { softRatio?: number; hardRatio?: number } = {},
): PoolAdmissionDecision {
  const maxConn = Math.max(1, snapshot.maxConnections);
  const softRatio = thresholds.softRatio ?? 0.8;
  const hardRatio = thresholds.hardRatio ?? 0.95;
  const ratio = Number(
    (
      (Math.max(0, snapshot.activeConnections) + Math.max(0, snapshot.waitingCount)) /
      maxConn
    ).toFixed(4),
  );

  if (ratio >= hardRatio) {
    return {
      action: "CIRCUIT_OPEN",
      utilizationRatio: ratio,
      admitted: priority === "critical" && snapshot.activeConnections < maxConn,
    };
  }

  if (ratio >= softRatio && priority === "background") {
    return {
      action: "SHED_LOW_PRIORITY",
      utilizationRatio: ratio,
      admitted: false,
    };
  }

  return {
    action: "ADMIT",
    utilizationRatio: ratio,
    admitted: true,
  };
}

export function computeBackupManifestRootDigest(manifest: BackupManifest): string {
  const sortedChunks = [...manifest.chunks]
    .map((c) => `${c.chunkId}:${c.expectedSha256.toLowerCase()}`)
    .sort();
  return createHash("sha256")
    .update(`${manifest.manifestId}:${manifest.schemaVersion}:${sortedChunks.join("|")}`, "utf8")
    .digest("hex");
}
