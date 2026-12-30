import fs from "node:fs";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  getActiveTenantInstallationId,
  normalizeTenantInstallationId,
  runWithMaintenanceBypassContext,
  runWithTenantContext,
  TENANT_RLS_BYPASS_VAR,
  TENANT_RLS_SESSION_VAR,
  TENANT_SCOPED_TABLES,
  TenantContextError,
  withAdminBypassTransaction,
  withTenantRlsExtension,
  withTenantTransaction,
} from "./tenant-rls";

const MIGRATION_PATH = path.resolve(
  process.cwd(),
  "prisma/migrations/20261230120000_tenant_row_level_security/migration.sql",
);

/**
 * Mirrors the PostgreSQL `NOBYPASSRLS` policy predicates defined in migration.sql
 * so cross-tenant read/write enforcement can be verified deterministically in offline CI
 * even when no PostgreSQL instance is running.
 */
class RlsEnforcedDbHarness {
  public repositories: Array<{ id: string; installationId: string | null; fullName: string }> = [];
  public pullRequests: Array<{ id: string; repositoryId: string; prNumber: number }> = [];
  public scanResults: Array<{ id: string; pullRequestId: string }> = [];
  public findings: Array<{ id: string; scanResultId: string; severity: string; snippet: string }> =
    [];

  private txInstallationId: string | null = null;
  private txBypass = false;
  private roleBypassRls = false;

  setRoleBypassRls(canBypass: boolean): void {
    this.roleBypassRls = canBypass;
  }

  private canReadRepository(repoId: string): boolean {
    if (this.roleBypassRls || this.txBypass) return true;
    const repo = this.repositories.find((r) => r.id === repoId);
    return Boolean(
      repo &&
      repo.installationId !== null &&
      this.txInstallationId !== null &&
      repo.installationId === this.txInstallationId,
    );
  }

  private canReadFinding(scanResultId: string): boolean {
    const scan = this.scanResults.find((s) => s.id === scanResultId);
    if (!scan) return false;
    const pr = this.pullRequests.find((p) => p.id === scan.pullRequestId);
    if (!pr) return false;
    return this.canReadRepository(pr.repositoryId);
  }

  createClient() {
    // eslint-disable-next-line @typescript-eslint/no-this-alias
    const self = this;

    const makeApi = () => ({
      async $executeRawUnsafe(sql: string, ...values: unknown[]) {
        if (sql.includes(TENANT_RLS_BYPASS_VAR)) {
          self.txBypass = sql.includes("'on'");
        }
        if (sql.includes(TENANT_RLS_SESSION_VAR)) {
          const val = values[0];
          self.txInstallationId = typeof val === "string" && val.trim() ? val.trim() : null;
        }
      },
      repository: {
        async findMany() {
          return self.repositories.filter((r) => self.canReadRepository(r.id));
        },
        async create({
          data,
        }: {
          data: { id: string; installationId: string | null; fullName: string };
        }) {
          if (
            !self.roleBypassRls &&
            !self.txBypass &&
            (!data.installationId || data.installationId !== self.txInstallationId)
          ) {
            throw new Error('new row violates row-level security policy for table "Repository"');
          }
          self.repositories.push(data);
          return data;
        },
      },
      finding: {
        /** Deliberately executes without any application `WHERE` clause. */
        async findMany() {
          return self.findings.filter((f) => self.canReadFinding(f.scanResultId));
        },
        async create({
          data,
        }: {
          data: { id: string; scanResultId: string; severity: string; snippet: string };
        }) {
          if (!self.canReadFinding(data.scanResultId)) {
            throw new Error('new row violates row-level security policy for table "Finding"');
          }
          self.findings.push(data);
          return data;
        },
        async updateMany({ where, data }: { where: { id?: string }; data: { severity?: string } }) {
          let count = 0;
          for (const f of self.findings) {
            if (where.id && f.id !== where.id) continue;
            if (!self.canReadFinding(f.scanResultId)) continue;
            if (data.severity) f.severity = data.severity;
            count += 1;
          }
          return { count };
        },
      },
    });

    const client = {
      ...makeApi(),
      async $transaction<T>(fn: (tx: ReturnType<typeof makeApi>) => Promise<T>): Promise<T> {
        const prevInst = self.txInstallationId;
        const prevBypass = self.txBypass;
        try {
          return await fn(makeApi());
        } finally {
          // Simulates transaction-local (`set_config(..., true)`) reset on pool return
          self.txInstallationId = prevInst;
          self.txBypass = prevBypass;
        }
      },
    };
    return client;
  }
}

describe("PostgreSQL Tenant Row-Level Security (#3258)", () => {
  it("enables RLS with installation policies and NOBYPASSRLS role on every tenant-scoped table", () => {
    const sql = fs.readFileSync(MIGRATION_PATH, "utf8");

    expect(sql).toContain("CREATE ROLE secureflow_app");
    expect(sql).toContain("NOBYPASSRLS");
    expect(sql).toContain("current_setting('app.current_installation_id', true)");
    expect(sql).toContain("current_setting('app.rls_bypass', true)");

    for (const table of TENANT_SCOPED_TABLES) {
      expect(sql).toContain(`ALTER TABLE "${table.tableName}" ENABLE ROW LEVEL SECURITY;`);
      expect(sql).toContain(`CREATE POLICY ${table.policyName} ON "${table.tableName}"`);
      expect(sql).toContain("USING (");
      expect(sql).toContain("WITH CHECK (");
    }
  });

  it("blocks cross-tenant reads and writes under NOBYPASSRLS even when the application WHERE filter is omitted", async () => {
    const harness = new RlsEnforcedDbHarness();
    harness.setRoleBypassRls(false);
    harness.repositories.push(
      { id: "repo-a", installationId: "inst-1001", fullName: "acme/app-a" },
      { id: "repo-b", installationId: "inst-2002", fullName: "other/app-b" },
    );
    harness.pullRequests.push(
      { id: "pr-a", repositoryId: "repo-a", prNumber: 1 },
      { id: "pr-b", repositoryId: "repo-b", prNumber: 2 },
    );
    harness.scanResults.push(
      { id: "scan-a", pullRequestId: "pr-a" },
      { id: "scan-b", pullRequestId: "pr-b" },
    );
    harness.findings.push(
      { id: "find-a", scanResultId: "scan-a", severity: "HIGH", snippet: "tenant A secret" },
      { id: "find-b", scanResultId: "scan-b", severity: "CRITICAL", snippet: "tenant B secret" },
    );

    const db = harness.createClient();

    // 1. Query with NO tenant context -> fail closed (0 rows)
    const noTenantRows = await db.finding.findMany();
    expect(noTenantRows).toHaveLength(0);

    // 2. Query inside Tenant A transaction WITH NO WHERE FILTER -> returns ONLY Tenant A rows
    const tenantAFindings = await withTenantTransaction(db, "inst-1001", async (tx) => {
      return tx.finding.findMany();
    });
    expect(tenantAFindings).toHaveLength(1);
    expect(tenantAFindings[0]?.id).toBe("find-a");

    // 3. Cross-tenant write attempt (Tenant A trying to insert/update Tenant B data) -> blocked
    await expect(
      withTenantTransaction(db, "inst-1001", async (tx) => {
        return tx.finding.create({
          data: {
            id: "find-forged",
            scanResultId: "scan-b",
            severity: "LOW",
            snippet: "forged",
          },
        });
      }),
    ).rejects.toThrow(/row-level security policy/);

    await expect(
      withTenantTransaction(db, "inst-1001", async (tx) => {
        return tx.repository.create({
          data: { id: "repo-spoof", installationId: "inst-2002", fullName: "spoof/repo" },
        });
      }),
    ).rejects.toThrow(/row-level security policy/);

    const crossTenantUpdate = await withTenantTransaction(db, "inst-1001", async (tx) => {
      return tx.finding.updateMany({ where: { id: "find-b" }, data: { severity: "LOW" } });
    });
    expect(crossTenantUpdate.count).toBe(0);
    expect(harness.findings.find((f) => f.id === "find-b")?.severity).toBe("CRITICAL");

    // 4. After transaction exits (connection returned to pool), session context is cleared
    expect(await db.finding.findMany()).toHaveLength(0);

    // 5. Explicit admin/maintenance bypass sees all tenants and resets cleanly on exit
    const allForMaintenance = await withAdminBypassTransaction(
      db,
      "retention-sweep",
      async (tx) => {
        return tx.finding.findMany();
      },
    );
    expect(allForMaintenance).toHaveLength(2);
    expect(await db.finding.findMany()).toHaveLength(0);
  });

  it("sets transaction-local GUCs safely across concurrent connection-pool usage", async () => {
    const executedQueries: Array<{ sql: string; values: unknown[] }> = [];
    const mockTx = {
      $executeRawUnsafe: vi.fn(async (sql: string, ...values: unknown[]) => {
        executedQueries.push({ sql, values });
      }),
      finding: {
        findMany: vi.fn(async () => [{ id: "f-1" }]),
      },
    };
    const mockPrisma = {
      $transaction: vi.fn(async (cb: (tx: typeof mockTx) => Promise<unknown>) => cb(mockTx)),
      $executeRawUnsafe: mockTx.$executeRawUnsafe,
    };

    const result = await withTenantTransaction(mockPrisma, 987654, async (tx) => {
      expect(getActiveTenantInstallationId()).toBe("987654");
      return tx.finding.findMany();
    });

    expect(result).toEqual([{ id: "f-1" }]);
    expect(executedQueries[0]?.sql).toBe("SELECT set_config('app.rls_bypass', 'off', true)");
    expect(executedQueries[1]?.sql).toBe(
      "SELECT set_config('app.current_installation_id', $1, true)",
    );
    expect(executedQueries[1]?.values).toEqual(["987654"]);
    expect(getActiveTenantInstallationId()).toBeUndefined();

    // Concurrent AsyncLocalStorage tenant contexts stay strictly isolated
    const [ctxA, ctxB] = await Promise.all([
      runWithTenantContext("inst-A", async () => {
        await new Promise((r) => setTimeout(r, 10));
        return getActiveTenantInstallationId();
      }),
      runWithTenantContext("inst-B", async () => {
        await new Promise((r) => setTimeout(r, 5));
        return getActiveTenantInstallationId();
      }),
    ]);
    expect(ctxA).toBe("inst-A");
    expect(ctxB).toBe("inst-B");

    await runWithMaintenanceBypassContext(async () => {
      expect(getActiveTenantInstallationId()).toBeUndefined();
    });

    expect(() => normalizeTenantInstallationId("")).toThrow(TenantContextError);
    expect(() => normalizeTenantInstallationId("123; DROP TABLE")).toThrow(TenantContextError);
  });

  it("wraps unqualified Prisma tenant queries in RLS transactions via withTenantRlsExtension", async () => {
    const gucCalls: Array<{ sql: string; values: unknown[] }> = [];
    const txFindingFindMany = vi.fn(async () => [{ id: "isolated-finding" }]);

    const baseClient: any = {
      $executeRawUnsafe: vi.fn(),
      $transaction: vi.fn(async (cb: (tx: any) => Promise<unknown>) =>
        cb({
          $executeRawUnsafe: vi.fn(async (sql: string, ...values: unknown[]) => {
            gucCalls.push({ sql, values });
          }),
          finding: { findMany: txFindingFindMany },
        }),
      ),
      $extends(ext: any) {
        const op = ext.query.$allModels.$allOperations;
        return {
          ...baseClient,
          finding: {
            findMany: (args: unknown = {}) =>
              op({
                model: "Finding",
                operation: "findMany",
                args,
                query: async () => [{ id: "unwrapped" }],
              }),
          },
        };
      },
    };

    const extended = withTenantRlsExtension(baseClient);
    const rows = await runWithTenantContext("inst-777", () => extended.finding.findMany({}));

    expect(rows).toEqual([{ id: "isolated-finding" }]);
    expect(gucCalls).toEqual([
      { sql: "SELECT set_config('app.rls_bypass', 'off', true)", values: [] },
      { sql: "SELECT set_config('app.current_installation_id', $1, true)", values: ["inst-777"] },
    ]);
  });
});
