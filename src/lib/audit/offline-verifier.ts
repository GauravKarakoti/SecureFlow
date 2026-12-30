/**
 * Database-Free Offline Audit Log & Signed Checkpoint Verifier (#3260)
 *
 * Allows independent auditors to verify an exported audit log bundle against
 * externally signed checkpoints and distributed public keys without connecting
 * to PostgreSQL or holding private signing keys.
 */

import { AUDIT_LOG_GENESIS_HASH, computeAuditEntryHash } from "./hash-utils";
import {
  parseAuditPublicKeySet,
  verifySignedChainCheckpoint,
  type AuditPublicKeyEntry,
  type SignedAuditChainCheckpoint,
} from "./signed-checkpoints";

export interface ExportedAuditEntry {
  id: string;
  userId?: string | null;
  actor?: string | null;
  action: string;
  resource?: string | null;
  decision?: string | null;
  metadata?: unknown;
  timestamp: string | Date;
  previousHash?: string | null;
  entryHash?: string | null;
}

export type OfflineVerificationFailureCode =
  | "INVALID_EXPORT_FORMAT"
  | "INVALID_CHECKPOINT_FORMAT"
  | "MISSING_CHECKPOINTS"
  | "UNKNOWN_SIGNING_KEY"
  | "REVOKED_SIGNING_KEY"
  | "UNSUPPORTED_ALGORITHM"
  | "INVALID_CHECKPOINT_SIGNATURE"
  | "CHECKPOINT_REGRESSION"
  | "MISSING_HASH_FIELDS"
  | "MODIFIED_ENTRY"
  | "REORDERED_ENTRIES"
  | "DELETED_ENTRIES"
  | "DUPLICATE_ENTRY"
  | "CHECKPOINT_HEAD_MISMATCH";

export interface OfflineAuditVerificationResult {
  valid: boolean;
  failureCode?: OfflineVerificationFailureCode;
  reason?: string;
  verifiedEntries: number;
  verifiedCheckpoints: number;
  latestChainHead?: string;
  failedEntryIndex?: number;
  failedEntryId?: string;
  failedCheckpointId?: string;
  keyIdsUsed: string[];
}

export interface VerifyOfflineAuditOptions {
  entries: readonly ExportedAuditEntry[] | string;
  checkpoints: readonly SignedAuditChainCheckpoint[] | string;
  publicKeys: readonly AuditPublicKeyEntry[] | Record<string, string> | string;
  genesisHash?: string;
  /** Default true: require at least one valid signed checkpoint for external proof. */
  requireCheckpoints?: boolean;
}

/**
 * Parses an exported audit log file from JSON array, wrapper `{ entries | rows | logs }`,
 * or newline-delimited JSON (NDJSON).
 */
export function parseExportedAuditLog(input: string): ExportedAuditEntry[] {
  const trimmed = input.trim();
  if (!trimmed) return [];

  if (trimmed.startsWith("[")) {
    const parsed = JSON.parse(trimmed) as unknown;
    if (Array.isArray(parsed)) {
      return parsed as ExportedAuditEntry[];
    }
  }

  if (trimmed.startsWith("{") && !/\r?\n\s*\{/.test(trimmed)) {
    const parsed = JSON.parse(trimmed) as unknown;
    if (parsed && typeof parsed === "object") {
      const obj = parsed as Record<string, unknown>;
      if (Array.isArray(obj.entries)) return obj.entries as ExportedAuditEntry[];
      if (Array.isArray(obj.rows)) return obj.rows as ExportedAuditEntry[];
      if (Array.isArray(obj.logs)) return obj.logs as ExportedAuditEntry[];
    }
  }

  return trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as ExportedAuditEntry);
}

/**
 * Parses one or more signed checkpoints from JSON object, JSON array,
 * `{ checkpoints: [...] }`, or NDJSON lines.
 */
export function parseSignedCheckpoints(input: string): SignedAuditChainCheckpoint[] {
  const trimmed = input.trim();
  if (!trimmed) return [];

  if (trimmed.startsWith("[")) {
    return JSON.parse(trimmed) as SignedAuditChainCheckpoint[];
  }

  if (trimmed.startsWith("{") && !trimmed.includes("\n{")) {
    const parsed = JSON.parse(trimmed) as unknown;
    if (parsed && typeof parsed === "object") {
      const obj = parsed as Record<string, unknown>;
      if (Array.isArray(obj.checkpoints)) {
        return obj.checkpoints as SignedAuditChainCheckpoint[];
      }
      return [parsed as SignedAuditChainCheckpoint];
    }
  }

  return trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as SignedAuditChainCheckpoint);
}

/**
 * Cryptographically verifies an exported audit log against externally signed
 * checkpoints and public keys with zero database access.
 *
 * Detects:
 * - Modified entry fields or hashes (`MODIFIED_ENTRY`)
 * - Deleted entries at start, middle, or end of export (`DELETED_ENTRIES`)
 * - Swapped/reordered entries (`REORDERED_ENTRIES`)
 * - Full database hash-chain rewrites (`CHECKPOINT_HEAD_MISMATCH`)
 * - Invalid/revoked checkpoint keys or forged signatures (`INVALID_CHECKPOINT_SIGNATURE`, etc.)
 */
export function verifyOfflineAuditExport(
  options: VerifyOfflineAuditOptions,
): OfflineAuditVerificationResult {
  const genesisHash = options.genesisHash ?? AUDIT_LOG_GENESIS_HASH;
  const requireCheckpoints = options.requireCheckpoints ?? true;

  let entries: ExportedAuditEntry[];
  try {
    entries =
      typeof options.entries === "string"
        ? parseExportedAuditLog(options.entries)
        : [...options.entries];
  } catch (err) {
    return {
      valid: false,
      failureCode: "INVALID_EXPORT_FORMAT",
      reason: `Failed to parse audit export: ${err instanceof Error ? err.message : String(err)}`,
      verifiedEntries: 0,
      verifiedCheckpoints: 0,
      keyIdsUsed: [],
    };
  }

  let rawCheckpoints: SignedAuditChainCheckpoint[];
  try {
    rawCheckpoints =
      typeof options.checkpoints === "string"
        ? parseSignedCheckpoints(options.checkpoints)
        : [...options.checkpoints];
  } catch (err) {
    return {
      valid: false,
      failureCode: "INVALID_CHECKPOINT_FORMAT",
      reason: `Failed to parse checkpoints: ${err instanceof Error ? err.message : String(err)}`,
      verifiedEntries: 0,
      verifiedCheckpoints: 0,
      keyIdsUsed: [],
    };
  }

  const publicKeys = Array.isArray(options.publicKeys)
    ? options.publicKeys
    : parseAuditPublicKeySet(options.publicKeys);

  if (requireCheckpoints && rawCheckpoints.length === 0) {
    return {
      valid: false,
      failureCode: "MISSING_CHECKPOINTS",
      reason: "At least one signed checkpoint is required to verify an export offline.",
      verifiedEntries: 0,
      verifiedCheckpoints: 0,
      keyIdsUsed: [],
    };
  }

  // 1. Verify all checkpoint signatures and chronological monotonicity
  const sortedCheckpoints = [...rawCheckpoints];
  const keyIdsUsedSet = new Set<string>();

  for (let i = 0; i < sortedCheckpoints.length; i++) {
    const cp = sortedCheckpoints[i]!;
    const sigCheck = verifySignedChainCheckpoint(cp, publicKeys);
    if (!sigCheck.valid) {
      return {
        valid: false,
        failureCode: sigCheck.reasonCode ?? "INVALID_CHECKPOINT_SIGNATURE",
        reason: sigCheck.reason ?? "Checkpoint signature verification failed.",
        verifiedEntries: 0,
        verifiedCheckpoints: i,
        failedCheckpointId: cp?.checkpointId,
        keyIdsUsed: Array.from(keyIdsUsedSet),
      };
    }

    keyIdsUsedSet.add(cp.keyId);

    if (i > 0) {
      const prev = sortedCheckpoints[i - 1]!;
      if (cp.entryCount < prev.entryCount) {
        return {
          valid: false,
          failureCode: "CHECKPOINT_REGRESSION",
          reason: `Checkpoint ${cp.checkpointId} has entryCount=${cp.entryCount} smaller than prior checkpoint ${prev.checkpointId} (${prev.entryCount}).`,
          verifiedEntries: 0,
          verifiedCheckpoints: i,
          failedCheckpointId: cp.checkpointId,
          keyIdsUsed: Array.from(keyIdsUsedSet),
        };
      }
      if (Date.parse(cp.timestamp) < Date.parse(prev.timestamp)) {
        return {
          valid: false,
          failureCode: "CHECKPOINT_REGRESSION",
          reason: `Checkpoint ${cp.checkpointId} timestamp regressed before prior checkpoint ${prev.checkpointId}.`,
          verifiedEntries: 0,
          verifiedCheckpoints: i,
          failedCheckpointId: cp.checkpointId,
          keyIdsUsed: Array.from(keyIdsUsedSet),
        };
      }
      if (cp.previousChainHead && cp.previousChainHead !== prev.chainHead) {
        return {
          valid: false,
          failureCode: "CHECKPOINT_REGRESSION",
          reason: `Checkpoint ${cp.checkpointId} previousChainHead does not match prior checkpoint chainHead.`,
          verifiedEntries: 0,
          verifiedCheckpoints: i,
          failedCheckpointId: cp.checkpointId,
          keyIdsUsed: Array.from(keyIdsUsedSet),
        };
      }
    }
  }

  // Index known entry hashes in export to distinguish reordering vs deletion
  const knownEntryHashes = new Set<string>();
  for (const row of entries) {
    if (typeof row?.entryHash === "string" && row.entryHash.trim()) {
      knownEntryHashes.add(row.entryHash.trim().toLowerCase());
    }
  }

  const seenIds = new Set<string>();
  const seenHashes = new Set<string>();
  let expectedPreviousHash = genesisHash.toLowerCase();
  let previousTimestampMs = -Infinity;

  // 2. Verify every entry's hash integrity, sequence ordering, and completeness
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    const entryId = entry?.id ?? `index-${i}`;

    if (
      !entry ||
      typeof entry.previousHash !== "string" ||
      !entry.previousHash.trim() ||
      typeof entry.entryHash !== "string" ||
      !entry.entryHash.trim()
    ) {
      return {
        valid: false,
        failureCode: "MISSING_HASH_FIELDS",
        reason: `Entry ${entryId} at index ${i} is missing previousHash or entryHash.`,
        verifiedEntries: i,
        verifiedCheckpoints: sortedCheckpoints.length,
        failedEntryIndex: i,
        failedEntryId: entryId,
        keyIdsUsed: Array.from(keyIdsUsedSet),
      };
    }

    const prevHash = entry.previousHash.trim().toLowerCase();
    const entryHash = entry.entryHash.trim().toLowerCase();

    if (seenIds.has(entryId) || seenHashes.has(entryHash)) {
      return {
        valid: false,
        failureCode: "DUPLICATE_ENTRY",
        reason: `Duplicate entry ID or entryHash encountered at ${entryId} (index ${i}).`,
        verifiedEntries: i,
        verifiedCheckpoints: sortedCheckpoints.length,
        failedEntryIndex: i,
        failedEntryId: entryId,
        keyIdsUsed: Array.from(keyIdsUsedSet),
      };
    }
    seenIds.add(entryId);
    seenHashes.add(entryHash);

    // Check internal hash integrity of this row first
    const timestampMs = Date.parse(String(entry.timestamp));
    if (!Number.isFinite(timestampMs)) {
      return {
        valid: false,
        failureCode: "MODIFIED_ENTRY",
        reason: `Entry ${entryId} at index ${i} has an invalid timestamp (${String(entry.timestamp)}).`,
        verifiedEntries: i,
        verifiedCheckpoints: sortedCheckpoints.length,
        failedEntryIndex: i,
        failedEntryId: entryId,
        keyIdsUsed: Array.from(keyIdsUsedSet),
      };
    }

    const recomputedHash = computeAuditEntryHash({
      previousHash: prevHash,
      timestamp: entry.timestamp,
      action: entry.action,
      resource: entry.resource ?? "",
      decision: entry.decision ?? null,
      userId: entry.userId ?? null,
      metadata: entry.metadata ?? null,
    }).toLowerCase();

    if (recomputedHash !== entryHash) {
      return {
        valid: false,
        failureCode: "MODIFIED_ENTRY",
        reason: `Entry ${entryId} (index ${i}) failed cryptographic hash verification (expected ${recomputedHash}, got ${entryHash}).`,
        verifiedEntries: i,
        verifiedCheckpoints: sortedCheckpoints.length,
        failedEntryIndex: i,
        failedEntryId: entryId,
        keyIdsUsed: Array.from(keyIdsUsedSet),
      };
    }

    // Check timestamp ordering against previous entry
    if (timestampMs < previousTimestampMs) {
      return {
        valid: false,
        failureCode: "REORDERED_ENTRIES",
        reason: `Entry ${entryId} (index ${i}) has timestamp earlier than the preceding entry.`,
        verifiedEntries: i,
        verifiedCheckpoints: sortedCheckpoints.length,
        failedEntryIndex: i,
        failedEntryId: entryId,
        keyIdsUsed: Array.from(keyIdsUsedSet),
      };
    }
    previousTimestampMs = timestampMs;

    // Check chain linkage (distinguishing deletion vs reordering)
    if (prevHash !== expectedPreviousHash) {
      const appearsReordered =
        (i > 0 && prevHash === genesisHash.toLowerCase()) ||
        (knownEntryHashes.has(prevHash) && !seenHashes.has(prevHash)) ||
        (seenHashes.has(prevHash) && prevHash !== expectedPreviousHash);

      return {
        valid: false,
        failureCode: appearsReordered ? "REORDERED_ENTRIES" : "DELETED_ENTRIES",
        reason: appearsReordered
          ? `Entry ${entryId} (index ${i}) appears out of chronological chain order (previousHash=${prevHash}, expected=${expectedPreviousHash}).`
          : i === 0
            ? `Leading entry ${entryId} does not link to genesis hash (earlier entries were deleted or truncated).`
            : `Missing entry before ${entryId} (index ${i}): expected previousHash ${expectedPreviousHash}, got ${prevHash}.`,
        verifiedEntries: i,
        verifiedCheckpoints: sortedCheckpoints.length,
        failedEntryIndex: i,
        failedEntryId: entryId,
        keyIdsUsed: Array.from(keyIdsUsedSet),
      };
    }

    expectedPreviousHash = entryHash;
  }

  // 3. Cross-check every signed checkpoint against the verified export chain
  for (const cp of sortedCheckpoints) {
    if (cp.entryCount > entries.length) {
      return {
        valid: false,
        failureCode: "DELETED_ENTRIES",
        reason: `Export is incomplete: signed checkpoint ${cp.checkpointId} attests to ${cp.entryCount} entries, but export contains only ${entries.length}.`,
        verifiedEntries: entries.length,
        verifiedCheckpoints: sortedCheckpoints.length,
        failedCheckpointId: cp.checkpointId,
        keyIdsUsed: Array.from(keyIdsUsedSet),
      };
    }

    const anchoredHash =
      cp.entryCount === 0
        ? genesisHash.toLowerCase()
        : entries[cp.entryCount - 1]!.entryHash!.trim().toLowerCase();

    if (anchoredHash !== cp.chainHead.trim().toLowerCase()) {
      return {
        valid: false,
        failureCode: "CHECKPOINT_HEAD_MISMATCH",
        reason: `Chain head mismatch at checkpoint ${cp.checkpointId} (entry #${cp.entryCount}): signed checkpoint recorded ${cp.chainHead}, export produced ${anchoredHash}.`,
        verifiedEntries: entries.length,
        verifiedCheckpoints: sortedCheckpoints.length,
        failedCheckpointId: cp.checkpointId,
        failedEntryIndex: cp.entryCount > 0 ? cp.entryCount - 1 : undefined,
        failedEntryId: cp.entryCount > 0 ? entries[cp.entryCount - 1]?.id : undefined,
        keyIdsUsed: Array.from(keyIdsUsedSet),
      };
    }
  }

  const latestChainHead =
    entries.length > 0
      ? entries[entries.length - 1]!.entryHash!.trim().toLowerCase()
      : genesisHash.toLowerCase();

  return {
    valid: true,
    verifiedEntries: entries.length,
    verifiedCheckpoints: sortedCheckpoints.length,
    latestChainHead,
    keyIdsUsed: Array.from(keyIdsUsedSet),
  };
}
