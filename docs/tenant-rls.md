# PostgreSQL Tenant Row-Level Security (RLS) (#3258)

SecureFlow enforces database-level installation isolation with PostgreSQL Row-Level Security (RLS) so that even if an application query omits a `WHERE` filter, one GitHub App installation cannot read, insert, update, or delete another installation's data.

## Architecture

### Session Variables & Functions

PostgreSQL migration `prisma/migrations/20261230120000_tenant_row_level_security/migration.sql` defines two transaction-safe session functions:

- `public.secureflow_current_installation_id()`: reads `NULLIF(btrim(current_setting('app.current_installation_id', true)), '')`.
- `public.secureflow_rls_bypass_enabled()`: returns `true` only when `app.rls_bypass` is `'on'`.

When `app.current_installation_id` is unset and `app.rls_bypass` is off, every policy evaluates to **false** (fail-closed).

### Transaction-Local Context (Connection Pool Safe)

Helpers in `src/lib/db/tenant-rls.ts` never use session-wide `SET`:

- `withTenantTransaction(prisma, installationId, fn)` and `withTenantRlsExtension(prisma)` (`runWithTenantContext`) run inside `prisma.$transaction(...)` and invoke:
  - `SELECT set_config('app.rls_bypass', 'off', true)`
  - `SELECT set_config('app.current_installation_id', $1, true)`
- Passing `is_local = true` scopes the variable strictly to the active transaction (`SET LOCAL`), so connections returned to PgBouncer (transaction pooling) or `pg.Pool` never retain stale tenant state.

### Tenant-Scoped Tables Covered

19 installation-scoped tables are protected (registered in `TENANT_SCOPED_TABLES`):

- **Direct `installationId`**: `Repository`, `webhook_deliveries`, `installation_settings`, `installation_token_usage`, `backup_index_records`, `scan_cache` (`tenantId`).
- **Repository foreign key**: `PullRequest`, `FindingTriage`, `stored_scan_inputs`, `dismissal_approval_requests`, `repository_policy_overrides`, `repository_policy_rule_overrides`, `RepositoryGroupMember`, `WebhookEvent`, `ScanJob`.
- **Transitive foreign keys**: `ScanResult` (via `PullRequest`), `Finding` (via `ScanResult`), `FindingNote` and `remediation_patches` (via `Finding`).

## Migration & Production Rollout Plan

1. **Pre-flight (Schema & Role Creation)**
   - Apply the migration (`npx prisma migrate deploy`) using the **privileged migration/owner role**.
   - Ensure `secureflow_app` exists with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION` and holds `SELECT, INSERT, UPDATE, DELETE` on all tables.
2. **Staged Application Cutover**
   - Deploy application code containing `withTenantRlsExtension`, `runWithTenantContext` (in scan engine, webhook processor, installation export/erasure routes), and `runWithMaintenanceBypassContext` (in retention/maintenance scripts).
   - Switch runtime `DATABASE_URL` / `DATABASE_POOL_URL` to connect as the restricted `secureflow_app` (`NOBYPASSRLS`) role.
   - Keep `DATABASE_MIGRATION_URL` / maintenance jobs pointing to the owner or dedicated maintenance role.
3. **Strict Owner Enforcement (Optional Hardening)**
   - Once all admin and background paths confirm transaction-local `withAdminBypassTransaction` or tenant scoping, optionally enable `ALTER TABLE ... FORCE ROW LEVEL SECURITY` if needed so even non-superuser table owners obey RLS.

## Admin & Maintenance Jobs

Cross-tenant background jobs (migrations, retention cleanup/purge in `scripts/retention.ts`, outage recovery, and cross-tenant admin reporting) operate via either:

1. Connecting with a dedicated maintenance connection (`DATABASE_ADMIN_URL` / owner role), **or**
2. Wrapping execution explicitly in `withAdminBypassTransaction(prisma, reason, async (tx) => ...)` / `runWithMaintenanceBypassContext(...)`, which sets `SELECT set_config('app.rls_bypass', 'on', true)` strictly for the lifetime of that single transaction.

## Rollback Plan

If RLS causes unexpected blocks during rollout, roll back without touching any application data:

1. **Immediate connection fallback (0 SQL changes):** Point `DATABASE_URL` back to the table-owner role (`BYPASSRLS`) and restart workers/web pods.
2. **Disable RLS in SQL (if owner role is unavailable):**
   ```sql
   ALTER TABLE "Repository" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "PullRequest" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "ScanResult" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "Finding" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "FindingNote" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "remediation_patches" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "FindingTriage" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "stored_scan_inputs" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "dismissal_approval_requests" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "repository_policy_overrides" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "repository_policy_rule_overrides" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "RepositoryGroupMember" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "WebhookEvent" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "webhook_deliveries" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "ScanJob" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "scan_cache" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "installation_settings" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "installation_token_usage" DISABLE ROW LEVEL SECURITY;
   ALTER TABLE "backup_index_records" DISABLE ROW LEVEL SECURITY;
   ```
   All application-level `userId` / `installationId` `WHERE` filters remain intact as defense in depth.
