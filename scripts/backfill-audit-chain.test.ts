import { describe, it, expect, vi } from "vitest";
import { backfillAuditChain } from "./backfill-audit-chain";
import { AUDIT_LOG_GENESIS_HASH, computeAuditEntryHash } from "@/lib/audit/hash-utils";
import { verifyFullAuditChain } from "@/lib/audit/verify-chain";

function makeMockAuditDb(initialRows: any[]) {
  const rows = initialRows.map((r) => ({ ...r }));
  const db: any = {
    rows,
    auditLog: {
      findUnique: vi.fn(async ({ where }: any) => rows.find((r) => r.id === where.id) || null),
      findMany: vi.fn(async ({ where, orderBy, take }: any) => {
        let list = [...rows];
        if (where?.entryHash?.not === null) {
          list = list.filter((r) => r.entryHash != null);
        }
        if (where?.OR) {
          list = list.filter((r) => {
            for (const c of where.OR) {
              if (c.timestamp?.gt && new Date(r.timestamp) > new Date(c.timestamp.gt)) return true;
              if (c.AND) {
                const ts = c.AND.find((x: any) => x.timestamp)?.timestamp;
                const idGt = c.AND.find((x: any) => x.id?.gt)?.id?.gt;
                if (
                  ts &&
                  idGt &&
                  new Date(r.timestamp).getTime() === new Date(ts).getTime() &&
                  r.id > idGt
                ) {
                  return true;
                }
              }
            }
            return false;
          });
        }
        if (orderBy) {
          list.sort((a, b) => {
            const diff = new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
            return diff !== 0 ? diff : a.id.localeCompare(b.id);
          });
        }
        return take !== undefined ? list.slice(0, take) : list;
      }),
      update: vi.fn(async ({ where, data }: any) => {
        const target = rows.find((r) => r.id === where.id);
        if (target) Object.assign(target, data);
        return target;
      }),
    },
    $transaction: vi.fn(async (cb: (tx: any) => Promise<any>) => cb(db)),
    $executeRawUnsafe: vi.fn(async () => 1),
  };
  return db;
}

describe("backfillAuditChain (#2511)", () => {
  it("reports counts in dry-run mode without mutating rows", async () => {
    const db = makeMockAuditDb([
      {
        id: "old-1",
        userId: "u1",
        action: "LOGIN",
        resource: "auth",
        decision: "ALLOW",
        metadata: null,
        timestamp: new Date("2026-01-01T00:00:00Z"),
        previousHash: null,
        entryHash: null,
      },
      {
        id: "old-2",
        userId: "u1",
        action: "SCAN",
        resource: "repo-1",
        decision: "PASS",
        metadata: null,
        timestamp: new Date("2026-01-01T00:01:00Z"),
        previousHash: null,
        entryHash: null,
      },
    ]);

    const res = await backfillAuditChain(db, { apply: false });
    expect(res.mode).toBe("dry-run");
    expect(res.legacyRows).toBe(2);
    expect(res.updatedCount).toBe(2);
    expect(db.auditLog.update).not.toHaveBeenCalled();
    expect(db.rows[0].entryHash).toBeNull();
  });

  it("seals unchained legacy rows from genesis in apply mode and passes verifyFullAuditChain", async () => {
    const db = makeMockAuditDb([
      {
        id: "old-1",
        userId: "u1",
        action: "LOGIN",
        resource: "auth",
        decision: "ALLOW",
        metadata: { ip: "1.2.3.4" },
        timestamp: new Date("2026-01-01T00:00:00Z"),
        previousHash: null,
        entryHash: null,
      },
      {
        id: "old-2",
        userId: "u2",
        action: "POLICY_EDIT",
        resource: "policy-1",
        decision: "ALLOW",
        metadata: null,
        timestamp: new Date("2026-01-01T00:02:00Z"),
        previousHash: null,
        entryHash: null,
      },
    ]);

    const res = await backfillAuditChain(db, { apply: true });
    expect(res.mode).toBe("apply");
    expect(res.updatedCount).toBe(2);
    expect(db.rows[0].previousHash).toBe(AUDIT_LOG_GENESIS_HASH);
    expect(db.rows[1].previousHash).toBe(db.rows[0].entryHash);

    const check = await verifyFullAuditChain(db);
    expect(check.valid).toBe(true);
    expect(check.totalVerified).toBe(2);
  });

  it("refuses mixed legacy + chained backfill unless rechainAll is enabled, then seals full chain", async () => {
    const ts2 = new Date("2026-01-02T00:00:00Z");
    const chainedHash = computeAuditEntryHash({
      previousHash: AUDIT_LOG_GENESIS_HASH,
      timestamp: ts2,
      action: "NEW_ACTION",
      resource: "res-2",
      decision: "ALLOW",
      userId: "u1",
      metadata: null,
    });

    const db = makeMockAuditDb([
      {
        id: "legacy-1",
        userId: "u1",
        action: "OLD_ACTION",
        resource: "res-1",
        decision: "ALLOW",
        metadata: null,
        timestamp: new Date("2026-01-01T00:00:00Z"),
        previousHash: null,
        entryHash: null,
      },
      {
        id: "chained-2",
        userId: "u1",
        action: "NEW_ACTION",
        resource: "res-2",
        decision: "ALLOW",
        metadata: null,
        timestamp: ts2,
        previousHash: AUDIT_LOG_GENESIS_HASH,
        entryHash: chainedHash,
      },
    ]);

    let threw = false;
    try {
      await backfillAuditChain(db, { apply: true, rechainAll: false });
    } catch (e: any) {
      threw = true;
      expect(e.message).toContain("--rechain-all");
    }
    expect(threw).toBe(true);

    const sealed = await backfillAuditChain(db, { apply: true, rechainAll: true });
    expect(sealed.updatedCount).toBe(2);

    const check = await verifyFullAuditChain(db);
    expect(check.valid).toBe(true);
    expect(check.totalVerified).toBe(2);
  });

  it("falls back to auditLog.update when SET LOCAL throws on non-Postgres clients (#2935)", async () => {
    const db = makeMockAuditDb([
      {
        id: "sqlite-1",
        userId: "u1",
        action: "LOGIN",
        resource: "auth",
        decision: "ALLOW",
        metadata: null,
        timestamp: new Date("2026-01-01T00:00:00Z"),
        previousHash: null,
        entryHash: null,
      },
    ]);
    db.$queryRawUnsafe = vi.fn(async () => []);
    db.$executeRawUnsafe = vi.fn(async () => {
      throw new Error("SQLITE_ERROR: near SET");
    });

    const res = await backfillAuditChain(db, { apply: true });
    expect(res.updatedCount).toBe(1);
    expect(db.auditLog.update).toHaveBeenCalledTimes(1);
    expect(db.$executeRawUnsafe).toHaveBeenCalledTimes(1);

    const check = await verifyFullAuditChain(db);
    expect(check.valid).toBe(true);
    expect(check.totalVerified).toBe(1);
  });

  it("falls back to auditLog.update when raw SQL reports fewer affected rows than chunk size (#2935)", async () => {
    const db = makeMockAuditDb([
      {
        id: "partial-1",
        userId: "u1",
        action: "LOGIN",
        resource: "auth",
        decision: "ALLOW",
        metadata: null,
        timestamp: new Date("2026-01-01T00:00:00Z"),
        previousHash: null,
        entryHash: null,
      },
      {
        id: "partial-2",
        userId: "u1",
        action: "SCAN",
        resource: "repo-1",
        decision: "PASS",
        metadata: null,
        timestamp: new Date("2026-01-01T00:01:00Z"),
        previousHash: null,
        entryHash: null,
      },
    ]);
    db.$queryRawUnsafe = vi.fn(async () => []);
    db.$executeRawUnsafe = vi.fn(async () => 1);

    const res = await backfillAuditChain(db, { apply: true });
    expect(res.updatedCount).toBe(2);
    expect(db.auditLog.update).toHaveBeenCalledTimes(2);

    const check = await verifyFullAuditChain(db);
    expect(check.valid).toBe(true);
    expect(check.totalVerified).toBe(2);
  });

  it("uses batch UPDATE SQL without per-row ORM updates when Postgres locks succeed and affected rows match (#2935)", async () => {
    const db = makeMockAuditDb([
      {
        id: "pg-1",
        userId: "u1",
        action: "LOGIN",
        resource: "auth",
        decision: "ALLOW",
        metadata: null,
        timestamp: new Date("2026-01-01T00:00:00Z"),
        previousHash: null,
        entryHash: null,
      },
      {
        id: "pg-2",
        userId: "u1",
        action: "SCAN",
        resource: "repo-1",
        decision: "PASS",
        metadata: null,
        timestamp: new Date("2026-01-01T00:01:00Z"),
        previousHash: null,
        entryHash: null,
      },
    ]);
    db.$queryRawUnsafe = vi.fn(async () => []);
    db.$executeRawUnsafe = vi.fn(async (sql: string) => {
      if (sql.includes('UPDATE "AuditLog"')) {
        const tupleMatches = [...sql.matchAll(/\('([^']+)', '([^']+)', '([^']+)'\)/g)];
        for (const [, id, previousHash, entryHash] of tupleMatches) {
          const row = db.rows.find((r: any) => r.id === id);
          if (row) {
            row.previousHash = previousHash;
            row.entryHash = entryHash;
          }
        }
        return tupleMatches.length;
      }
      return 0;
    });

    const res = await backfillAuditChain(db, { apply: true });
    expect(res.updatedCount).toBe(2);
    expect(db.auditLog.update).not.toHaveBeenCalled();

    const check = await verifyFullAuditChain(db);
    expect(check.valid).toBe(true);
    expect(check.totalVerified).toBe(2);
  });
});
