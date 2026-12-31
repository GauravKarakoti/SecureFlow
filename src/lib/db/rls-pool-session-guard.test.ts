import { describe, expect, it } from "vitest";
import {
  auditPgBouncerConnectionUri,
  buildTenantScopedTransactionPreamble,
  inspectSqlForPoolStateLeakage,
} from "./rls-pool-session-guard";
import { validatePooledRuntimeConfig } from "./pool-config";
import { auditBackupConnectionSafety, createDatabaseBackup } from "./backup";

describe("PgBouncer transaction-mode guard & RLS tenant-session leakage detector (#3367)", () => {
  it("audits remote TLS, statement_cache_size, and direct-backup pooler restrictions", () => {
    const unsafeRemote = auditPgBouncerConnectionUri(
      "postgresql://user:pw@db.prod.example.com:6543/app?statement_cache_size=20",
      "app-tx-pool",
    );
    expect(unsafeRemote.safe).toBe(false);
    expect(unsafeRemote.issues.map((i) => i.code)).toEqual(
      expect.arrayContaining([
        "UNENCRYPTED_REMOTE_CONNECTION",
        "MISSING_PGBOUNCER_FLAG",
        "PREPARED_STATEMENTS_ENABLED",
      ]),
    );

    const safePool = auditPgBouncerConnectionUri(
      "postgresql://user:pw@db.prod.example.com:6543/app?pgbouncer=true&statement_cache_size=0&sslmode=require",
      "app-tx-pool",
    );
    expect(safePool.safe).toBe(true);

    const badBackup = auditPgBouncerConnectionUri(
      "postgresql://user:pw@db.prod.example.com:6543/app?pgbouncer=true&sslmode=require",
      "direct-backup",
    );
    expect(badBackup.safe).toBe(false);
    expect(badBackup.issues.map((i) => i.code)).toContain("PGBOUNCER_DISALLOWED_FOR_BACKUP");
  });

  it("detects session-wide SQL mutations that leak tenant RLS state across pooled connections", () => {
    const unsafeBatch = inspectSqlForPoolStateLeakage([
      "SET app.current_tenant_id = 'tenant-a';",
      "SELECT pg_advisory_lock(123);",
      "PREPARE q1 AS SELECT 1;",
      "CREATE TEMP TABLE scratch(id int);",
      "SET ROLE admin_role;",
    ]);

    expect(unsafeBatch.safe).toBe(false);
    expect(unsafeBatch.issues.map((i) => i.code)).toEqual([
      "UNSCOPED_SESSION_SET",
      "SESSION_ADVISORY_LOCK",
      "PREPARED_STATEMENT_IN_POOL",
      "PERSISTENT_TEMP_TABLE",
      "UNSCOPED_SET_ROLE",
    ]);

    const safeBatch = inspectSqlForPoolStateLeakage([
      "-- comment mentioning SET app.current_tenant_id",
      buildTenantScopedTransactionPreamble("org-tenant_123"),
      "SELECT pg_advisory_xact_lock(456);",
      "CREATE TEMP TABLE scratch(id int) ON COMMIT DROP;",
      "SELECT 'SET ROLE ignored in literal';",
    ]);
    expect(safeBatch.safe).toBe(true);

    expect(() => buildTenantScopedTransactionPreamble("bad'; DROP TABLE users;--")).toThrow(
      TypeError,
    );
  });

  it("integrates into pool-config.ts validatePooledRuntimeConfig and backup.ts direct-connection checks", async () => {
    const cfg = validatePooledRuntimeConfig({
      DATABASE_POOL_URL:
        "postgresql://user:pw@pool.internal.example.com:6543/app?pgbouncer=true&statement_cache_size=0&sslmode=require",
      DB_POOL_MAX: "25",
    } as NodeJS.ProcessEnv);
    expect(cfg.unconfigured).toBe(false);
    expect(cfg.uriAudit?.safe).toBe(true);

    const backupAudit = auditBackupConnectionSafety(
      "postgresql://user:pw@pool.example.com:6543/app?pgbouncer=true&sslmode=require",
    );
    expect(backupAudit.safe).toBe(false);

    await expect(
      createDatabaseBackup({
        connectionString:
          "postgresql://user:pw@pool.example.com:6543/app?pgbouncer=true&sslmode=require",
        strictDirectConnection: true,
        execCommand: async () => ({ stdout: "", stderr: "" }),
      }),
    ).rejects.toThrow(/direct PostgreSQL/i);
  });
});
