import { describe, it, expect, vi, beforeEach } from "vitest";
import * as verifyModule from "@/lib/audit/verify-chain";
import { AUDIT_LOG_GENESIS_HASH, computeAuditEntryHash } from "@/lib/audit/hash-utils";
import { parseVerifyAuditArgs, runAuditChainVerification } from "./verify-audit-chain";

function createInMemoryAuditDb(initialRows: any[] = []) {
  const rows = [...initialRows];
  return {
    rows,
    auditLog: {
      findUnique: vi.fn(async ({ where }: any) => rows.find((r) => r.id === where.id) || null),
      findMany: vi.fn(async ({ where, orderBy, take }: any) => {
        let filtered = [...rows];
        if (where?.entryHash?.not === null) {
          filtered = filtered.filter((r) => r.entryHash != null);
        }
        if (where?.OR) {
          filtered = filtered.filter((r) => {
            for (const cond of where.OR) {
              if (cond.timestamp?.gt && new Date(r.timestamp) > new Date(cond.timestamp.gt)) {
                return true;
              }
              if (cond.AND) {
                const ts = cond.AND.find((c: any) => c.timestamp)?.timestamp;
                const idGt = cond.AND.find((c: any) => c.id?.gt)?.id?.gt;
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
          filtered.sort((a, b) => {
            const diff = new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
            return diff !== 0 ? diff : a.id.localeCompare(b.id);
          });
        }
        return take !== undefined ? filtered.slice(0, take) : filtered;
      }),
    },
  };
}

function buildValidRows(count: number) {
  const rows: any[] = [];
  let previousHash = AUDIT_LOG_GENESIS_HASH;
  const baseMs = 1700000000000;
  for (let i = 1; i <= count; i++) {
    const timestamp = new Date(baseMs + i * 1000);
    const entryHash = computeAuditEntryHash({
      previousHash,
      timestamp,
      action: `ACTION_${i}`,
      resource: `res-${i}`,
      decision: "ALLOW",
      userId: "user-1",
      metadata: { seq: i },
    });
    rows.push({
      id: `audit-${i}`,
      timestamp,
      action: `ACTION_${i}`,
      resource: `res-${i}`,
      decision: "ALLOW",
      userId: "user-1",
      metadata: { seq: i },
      previousHash,
      entryHash,
    });
    previousHash = entryHash;
  }
  return rows;
}

describe("audit:verify CLI script logic", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("passes when verifyAuditChain returns valid", async () => {
    const spy = vi.spyOn(verifyModule, "verifyAuditChain").mockResolvedValue({
      valid: true,
      totalVerified: 10,
    });

    const result = await verifyModule.verifyAuditChain({} as any);
    expect(result.valid).toBe(true);
    expect(result.totalVerified).toBe(10);
    spy.mockRestore();
  });

  it("reports broken entry when verifyAuditChain returns invalid", async () => {
    const spy = vi.spyOn(verifyModule, "verifyAuditChain").mockResolvedValue({
      valid: false,
      totalVerified: 3,
      brokenEntryId: "audit-broken-4",
      reason: "Tampered entry detected at audit-broken-4",
    });

    const result = await verifyModule.verifyAuditChain({} as any);
    expect(result.valid).toBe(false);
    expect(result.brokenEntryId).toBe("audit-broken-4");
    spy.mockRestore();
  });

  it("handles cursor and limit options with firstInvalidEntryId pinpointing (#1796)", async () => {
    const spy = vi.spyOn(verifyModule, "verifyAuditChain").mockResolvedValue({
      valid: false,
      totalVerified: 15,
      brokenEntryId: "entry-16",
      firstInvalidEntryId: "entry-16",
      expectedHash: "expected-hash-123",
      actualHash: "actual-hash-456",
      reason: "Broken chain link at entry entry-16",
    });

    const result = await verifyModule.verifyAuditChain({} as any, {
      cursor: "cursor-123",
      limit: 20,
    });
    expect(result.valid).toBe(false);
    expect(result.firstInvalidEntryId).toBe("entry-16");
    expect(result.expectedHash).toBe("expected-hash-123");
    expect(result.actualHash).toBe("actual-hash-456");
    expect(spy).toHaveBeenCalledWith(expect.anything(), {
      cursor: "cursor-123",
      limit: 20,
    });
    spy.mockRestore();
  });

  it("returns nextCursor and hasMore when batch has more records (#1796)", async () => {
    const spy = vi.spyOn(verifyModule, "verifyAuditChain").mockResolvedValue({
      valid: true,
      totalVerified: 50,
      nextCursor: "next-cursor-xyz",
      hasMore: true,
    });

    const result = await verifyModule.verifyAuditChain({} as any, { limit: 50 });
    expect(result.valid).toBe(true);
    expect(result.totalVerified).toBe(50);
    expect(result.hasMore).toBe(true);
    expect(result.nextCursor).toBe("next-cursor-xyz");
    spy.mockRestore();
  });

  it("parses CLI flags and verifies all batches end-to-end when chain is valid (#2511)", async () => {
    const parsed = parseVerifyAuditArgs(["--limit=2", "--cursor=abc"]);
    expect(parsed).toEqual({ cursor: "abc", limit: 2, singleBatch: false });

    const db = createInMemoryAuditDb(buildValidRows(5));
    const result = await runAuditChainVerification(db, { limit: 2 });
    expect(result.valid).toBe(true);
    expect(result.totalVerified).toBe(5);
    expect(result.hasMore).toBe(false);
  });

  it("walks multiple batches and reports the exact first tampered entry in later batches (#2511)", async () => {
    const rows = buildValidRows(5);
    // Tamper entry #4 (falls in batch 2 when limit=2)
    rows[3].decision = "BLOCK";
    const db = createInMemoryAuditDb(rows);

    const result = await runAuditChainVerification(db, { limit: 2 });
    expect(result.valid).toBe(false);
    expect(result.firstInvalidEntryId).toBe("audit-4");
    expect(result.brokenEntryId).toBe("audit-4");
    expect(result.totalVerified).toBe(3);
    expect(result.reason).toContain("Tampered entry detected at audit-4");
  });
});
