import prisma from "@/lib/prisma";
import {
  AUDIT_LOG_GENESIS_HASH,
  type AuditEntryHashInput,
  computeAuditEntryHash,
  buildChainedAuditCreateData,
  resolveLatestAuditChainHash,
} from "./hash-utils";
import {
  buildAuditRangeProof,
  verifyAuditPageContinuity,
  type AuditChainSliceEntry,
  type AuditExportSortOrder,
  type AuditPageContinuityResult,
  type AuditRangeProof,
} from "./paginated-range-proof";

export {
  AUDIT_LOG_GENESIS_HASH,
  type AuditEntryHashInput,
  computeAuditEntryHash,
  buildChainedAuditCreateData,
  resolveLatestAuditChainHash,
};

/**
 * Input fields for writing a chained audit log entry.
 */
export interface WriteAuditLogData {
  userId?: string | null;
  action: string;
  resource?: string | null;
  decision?: string | null;
  metadata?: unknown;
  timestamp?: Date;
}

/**
 * Postgres advisory lock ID for serializing audit log chain writes.
 * Chosen as a 64-bit bigint hash: "audit_log_chain_lock" -> 0x41554449544c4f47 (4707736636746829639n).
 */
export const AUDIT_CHAIN_LOCK_KEY = "4707736636746829639";

/**
 * Writes an audit log entry inside a transaction, locking concurrency and
 * chaining from the latest existing entryHash (or AUDIT_LOG_GENESIS_HASH).
 *
 * If passed an existing transaction context `tx`, executes inside that `tx`.
 * Otherwise, wraps the write in `prisma.$transaction`.
 */
export async function writeChainedAuditLog(dbOrTx: any, data: WriteAuditLogData) {
  const executeInTx = async (tx: any) => {
    // Acquire transaction-scoped advisory lock if PostgreSQL supports it
    try {
      if (typeof tx.$executeRawUnsafe === "function") {
        await tx.$executeRawUnsafe(`SELECT pg_advisory_xact_lock(${AUDIT_CHAIN_LOCK_KEY})`);
      }
    } catch {
      // In SQLite, unit-test in-memory mocks, or environments without pg_advisory_xact_lock, ignore
    }

    // Find the latest chained entry to link against
    const lastChained = await tx.auditLog.findFirst({
      where: { entryHash: { not: null } },
      orderBy: [{ timestamp: "desc" }, { id: "desc" }],
      select: { id: true, entryHash: true },
    });

    const previousHash = lastChained?.entryHash || AUDIT_LOG_GENESIS_HASH;
    const timestamp = data.timestamp ?? new Date();

    const entryHash = computeAuditEntryHash({
      previousHash,
      timestamp,
      action: data.action,
      resource: data.resource,
      decision: data.decision,
      userId: data.userId,
      metadata: data.metadata,
    });

    return await tx.auditLog.create({
      data: {
        userId: data.userId ?? null,
        action: data.action,
        resource: data.resource ?? "",
        decision: data.decision ?? null,
        metadata: data.metadata as any,
        timestamp,
        previousHash,
        entryHash,
      },
    });
  };

  // If dbOrTx has $transaction, use it to start a new transaction
  if (typeof dbOrTx?.$transaction === "function") {
    return await dbOrTx.$transaction(async (tx: any) => executeInTx(tx));
  }

  // Otherwise, assume dbOrTx is already a transaction client or direct client
  return await executeInTx(dbOrTx || prisma);
}

/**
 * Generates a verifiable Merkle range proof and verifies intra-slice hash
 * continuity across a contiguous page of chained audit log records.
 */
export function verifyAuditChainSliceContinuity(
  entries: readonly AuditChainSliceEntry[],
  options: {
    expectedParentHash?: string | null;
    filterDigest?: string | null;
    sort?: AuditExportSortOrder;
  } = {},
): AuditRangeProof {
  return buildAuditRangeProof(entries, options);
}

/**
 * Verifies cryptographic continuity, non-duplication, and filter parity across
 * multiple paginated audit log export pages.
 */
export function verifyPaginatedAuditExport(
  pages: ReadonlyArray<{ entries: readonly AuditChainSliceEntry[]; proof: AuditRangeProof }>,
  options: {
    sort?: AuditExportSortOrder;
    expectedFilterDigest?: string | null;
  } = {},
): AuditPageContinuityResult {
  return verifyAuditPageContinuity(pages, options);
}
