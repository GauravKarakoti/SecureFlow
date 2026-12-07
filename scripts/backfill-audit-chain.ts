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

function escapeSqlLiteral(val: unknown): string {
  if (val === null || val === undefined) return "NULL";
  if (typeof val === "number" && Number.isFinite(val)) return String(val);
  return `'${String(val).replace(/'/g, "''")}'`;
}

export async function backfillAuditChain(
  dbClient: any,
  options: BackfillAuditChainOptions = {},
): Promise<BackfillAuditChainResult> {
  const apply = options.apply === true;
  const rechainAll = options.rechainAll === true;
  const concurrency = Math.max(1, Math.min(options.batchSize ?? 25, 100));

  const execute = async (tx: any): Promise<BackfillAuditChainResult> => {
    if (apply && typeof tx.$executeRawUnsafe === "function") {
      try {
        await tx.$executeRawUnsafe(`SET LOCAL lock_timeout = '5s'`);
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
    const pendingUpdates: Array<{ id: any; previousHash: string; entryHash: string }> = [];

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
        pendingUpdates.push({ id: row.id, previousHash, entryHash });
      }

      previousHash = entryHash;
    }

    if (apply && pendingUpdates.length > 0) {
      const sqlChunkSize = Math.max(50, Math.min(options.batchSize ?? 500, 1000));

      if (typeof tx.$executeRawUnsafe === "function") {
        for (let i = 0; i < pendingUpdates.length; i += sqlChunkSize) {
          const chunk = pendingUpdates.slice(i, i + sqlChunkSize);
          const valuesSql = chunk
            .map(
              (u) =>
                `(${escapeSqlLiteral(u.id)}, ${escapeSqlLiteral(u.previousHash)}, ${escapeSqlLiteral(u.entryHash)})`,
            )
            .join(",\n");

          // Adjust table/column names if your Prisma schema uses @@map / @map (e.g. audit_logs / previous_hash)
          await tx.$executeRawUnsafe(`
            WITH chain_updates (id, previous_hash, entry_hash) AS (
              VALUES
                ${valuesSql}
            )
            UPDATE "AuditLog" AS t
            SET
              "previousHash" = u.previous_hash,
              "entryHash" = u.entry_hash
            FROM chain_updates AS u
            WHERE t."id" = u.id
          `);
        }
      } else {
        for (let i = 0; i < pendingUpdates.length; i += concurrency) {
          const chunk = pendingUpdates.slice(i, i + concurrency);
          await Promise.all(
            chunk.map((u) =>
              tx.auditLog.update({
                where: { id: u.id },
                data: { previousHash: u.previousHash, entryHash: u.entryHash },
              }),
            ),
          );
        }
      }
    }

    return {
      mode: apply ? "apply" : "dry-run",
      totalRows,
      legacyRows,
      existingChainedRows,
      updatedCount: pendingUpdates.length,
      finalHash: previousHash,
    };
  };

  if (apply && typeof dbClient?.$transaction === "function") {
    return dbClient.$transaction(async (tx: any) => execute(tx), {
      maxWait: 15000,
      timeout: 180000,
    });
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
