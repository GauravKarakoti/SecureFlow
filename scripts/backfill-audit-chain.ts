import prisma from "../src/lib/prisma";
import { AUDIT_LOG_GENESIS_HASH, computeAuditEntryHash } from "../src/lib/audit/hash-utils";
import { AUDIT_CHAIN_LOCK_KEY } from "../src/lib/audit/audit-chain";

export interface BackfillAuditChainOptions {
  apply?: boolean;
  rechainAll?: boolean;
  batchSize?: number;
}

export interface BackfillAuditChainResult {
  mode: "dry-run" | "apply";
  totalRows: number;
  legacyRows: number;
  existingChainedRows: number;
  updatedCount: number;
  finalHash: string | null;
}

/**
 * Seals pre-chain AuditLog rows (`entryHash IS NULL`) chronologically using SHA-256
 * hash chaining starting from `AUDIT_LOG_GENESIS_HASH`.
 *
 * - Default mode is `dry-run` (`apply: false`) with zero database mutations.
 * - If unchained legacy rows coexist with already-chained rows, refuses mutation
 *   unless `rechainAll: true` is passed so existing links cannot be silently orphaned.
 */
export async function backfillAuditChain(
  dbClient: any,
  options: BackfillAuditChainOptions = {},
): Promise<BackfillAuditChainResult> {
  const apply = options.apply === true;
  const rechainAll = options.rechainAll === true;

  const execute = async (tx: any): Promise<BackfillAuditChainResult> => {
    if (apply && typeof tx.$executeRawUnsafe === "function") {
      try {
        await tx.$executeRawUnsafe(`SELECT pg_advisory_xact_lock(${AUDIT_CHAIN_LOCK_KEY})`);
      } catch {
        // Ignore on SQLite or in-memory test clients
      }
    }

    const rows: any[] = await tx.auditLog.findMany({
      orderBy: [{ timestamp: "asc" }, { id: "asc" }],
      select: {
        id: true,
        userId: true,
        action: true,
        resource: true,
        decision: true,
        metadata: true,
        timestamp: true,
        previousHash: true,
        entryHash: true,
      },
    });

    const totalRows = rows.length;
    const legacyRows = rows.filter((r) => !r.entryHash).length;
    const existingChainedRows = totalRows - legacyRows;

    if (totalRows === 0 || (legacyRows === 0 && !rechainAll)) {
      return {
        mode: apply ? "apply" : "dry-run",
        totalRows,
        legacyRows,
        existingChainedRows,
        updatedCount: 0,
        finalHash: totalRows > 0 ? (rows[rows.length - 1]?.entryHash ?? null) : null,
      };
    }

    if (legacyRows > 0 && existingChainedRows > 0 && !rechainAll) {
      throw new Error(
        `Cannot safely backfill ${legacyRows} unchained row(s) while ${existingChainedRows} chained row(s) already exist without re-anchoring. Re-run with --rechain-all to seal the entire AuditLog chronologically from genesis.`,
      );
    }

    let previousHash = AUDIT_LOG_GENESIS_HASH;
    let updatedCount = 0;

    for (const row of rows) {
      const entryHash = computeAuditEntryHash({
        previousHash,
        timestamp: row.timestamp,
        action: row.action,
        resource: row.resource,
        decision: row.decision,
        userId: row.userId,
        metadata: row.metadata,
      });

      if (row.previousHash !== previousHash || row.entryHash !== entryHash) {
        if (apply) {
          await tx.auditLog.update({
            where: { id: row.id },
            data: { previousHash, entryHash },
          });
        }
        updatedCount++;
      }

      previousHash = entryHash;
    }

    return {
      mode: apply ? "apply" : "dry-run",
      totalRows,
      legacyRows,
      existingChainedRows,
      updatedCount,
      finalHash: previousHash,
    };
  };

  if (apply && typeof dbClient?.$transaction === "function") {
    return dbClient.$transaction(async (tx: any) => execute(tx));
  }
  return execute(dbClient);
}

async function main() {
  const args = new Set(process.argv.slice(2));
  const apply = args.has("--apply");
  const rechainAll = args.has("--rechain-all");

  console.log(
    `🔐 SecureFlow Audit Log Backfill (${apply ? "APPLY" : "DRY-RUN"}${rechainAll ? ", rechain-all" : ""})...`,
  );

  try {
    const result = await backfillAuditChain(prisma, { apply, rechainAll });
    console.log(
      `Done: mode=${result.mode}, totalRows=${result.totalRows}, legacyRows=${result.legacyRows}, existingChainedRows=${result.existingChainedRows}, ${apply ? "updated" : "wouldUpdate"}=${result.updatedCount}`,
    );
    if (!apply && result.updatedCount > 0) {
      console.log("ℹ️  Pass --apply to persist hash chain values.");
    }
    process.exit(0);
  } catch (err: any) {
    console.error("❌ Audit log backfill failed:", err?.message || err);
    process.exit(1);
  } finally {
    await prisma.$disconnect().catch(() => {});
  }
}

const isTestEnv = process.env.NODE_ENV === "test" || process.env.VITEST === "true";
if (!isTestEnv) {
  void main();
}
