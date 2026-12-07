# Backup & Restore Guide (`scripts/backup.sh` & `scripts/restore.sh`)

Self-hosted SecureFlow deployments persist vulnerability findings, triage decisions, custom security policies, and cryptographic audit logs in PostgreSQL. This guide covers taking portable custom-format backups (`pg_dump -Fc`) and restoring them (`pg_restore`) using [`scripts/backup.sh`](../scripts/backup.sh) and [`scripts/restore.sh`](../scripts/restore.sh) across **Docker Compose**, **Neon**, and **Supabase**.

> **Looking for the Node/npm automation commands?** See also the [Database Backup, Restore & Verification Guide](./database-backup-restore.md) for `npm run db:backup`, `npm run db:restore`, `npm run db:verify-backup`, and Kubernetes `CronJob` templates.

---

## Security & Credential Handling

Both `scripts/backup.sh` and `scripts/restore.sh` are designed so secrets never leak to terminal output, logs, or process tables (`ps aux`):

- **No URLs or passwords printed**: Neither script echoes `DATABASE_URL`, `PGPASSWORD`, or userinfo credentials to `stdout` or `stderr`.
- **No passwords on CLI flags**: `DATABASE_URL` is parsed in-process into standard `libpq` environment variables (`PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGDATABASE`, `PGSSLMODE`, `PGCHANNELBINDING`) before invoking `pg_dump`, `pg_restore`, and `psql`.
- **Redacted error streams**: Any `stderr` emitted by PostgreSQL client tools is piped through a credential scrubber that replaces `postgres(ql)://...@` and literal `PGPASSWORD` values with `[REDACTED]`.
- **Restricted archive permissions**: Backups are written atomically via a temporary file and set to `chmod 600`.
- **Non-empty database guard**: `scripts/restore.sh` checks `information_schema.tables` (`public` schema) and refuses to overwrite an already-populated database unless `--force` is explicitly provided.

---

## Prerequisites

- **Docker Compose deployments**: `docker` with Compose v2 (`docker compose`) — `pg_dump`, `pg_restore`, and `psql` execute inside the `db` container, so no local PostgreSQL client is required on the host.
- **Managed Postgres (Neon / Supabase / RDS)**: PostgreSQL client utilities (`pg_dump`, `pg_restore`, and `psql`) matching or newer than your server's PostgreSQL major version (PostgreSQL 16+ recommended).

---

## 1. Backing Up the Database (`scripts/backup.sh`)

`scripts/backup.sh` creates a compressed custom archive (`.dump`) using `pg_dump -Fc --no-owner --no-privileges`, then validates the archive Table of Contents with `pg_restore --list`.

### Docker Compose

When running SecureFlow with [`docker-compose.yml`](../docker-compose.yml) (service `db`, default user/db `secureflow`):

```bash
# Writes backups/secureflow_<UTC_TIMESTAMP>.dump
./scripts/backup.sh --compose

# Write to a specific path
./scripts/backup.sh --compose --output /var/backups/secureflow-pre-upgrade.dump
```

If you customized the Compose service name, user, or database:

```bash
./scripts/backup.sh --compose --service db --user secureflow --db secureflow
```

### Managed Postgres (Neon)

Always use your **direct** (non-pooled) Neon connection string (`DATABASE_URL`), **not** `DATABASE_POOL_URL` (`-pooler`). Transaction-mode connection poolers reject or break `pg_dump` / `pg_restore` sessions.

```bash
export DATABASE_URL="postgresql://neondb_owner:<password>@ep-example.us-east-1.aws.neon.tech/neondb?sslmode=verify-full&channel_binding=require"
./scripts/backup.sh
```

### Managed Postgres (Supabase)

Use the **Direct connection** URI (port `5432`) or **Session mode** pooler URI (port `5432`) from Supabase Dashboard -> **Connect**, **not** the Transaction pooler (port `6543`):

```bash
export DATABASE_URL="postgresql://postgres:<password>@db.<project-ref>.supabase.co:5432/postgres?sslmode=require"
./scripts/backup.sh --dir ./backups
```

> Tip: Using `--no-owner --no-privileges` ensures dumps taken from Neon or Supabase restore cleanly into Docker Compose or another managed PostgreSQL provider without failing on provider-specific role ownership.

---

## 2. Restoring into an Empty Database (`scripts/restore.sh`)

Always test restores into an **empty database** first before touching production.

### Step-by-Step Empty-Database Restore

#### Option A: Fresh / Empty Target Database (Direct / Neon / Supabase)

1. **Create an empty target database** (or a clean Neon branch / fresh Postgres database):

   ```bash
   # Example on standalone Postgres: create an empty target DB
   createdb -h "$PGHOST" -U "$PGUSER" secureflow_restore_test
   ```

2. **Point `DATABASE_URL` at the empty database** (keep the URL exported only in your current shell session):

   ```bash
   export DATABASE_URL="postgresql://<user>:<password>@<host>:5432/secureflow_restore_test?sslmode=require"
   ```

3. **Run the restore**:

   ```bash
   ./scripts/restore.sh --file backups/secureflow_20261207T120000Z.dump
   ```

   Expected output flow:
   - Verifies archive readability with `pg_restore --list`.
   - Confirms `0` base tables exist in `public`.
   - Restores schema, data, indexes, and `_prisma_migrations` with `pg_restore -d "$PGDATABASE" --no-owner --no-privileges --exit-on-error`.

4. **Verify restored tables and Prisma migration state**:

   ```bash
   psql -c "SELECT COUNT(*) AS table_count FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE';"
   npx prisma migrate status
   ```

#### Option B: Empty Docker Compose Volume

1. **Start only the database service** with a clean `postgres_data` volume (without running `migrate` or `app` yet):

   ```bash
   docker compose up -d db
   ```

2. **Restore the dump into the empty `db` container**:

   ```bash
   ./scripts/restore.sh --compose --file backups/secureflow_20261207T120000Z.dump
   ```

3. **Apply any newer migrations and start SecureFlow**:

   ```bash
   docker compose run --rm migrate
   docker compose up -d app redis
   ```

### Overwriting an Existing Non-Empty Database (`--force`)

If the `public` schema already contains tables, `scripts/restore.sh` aborts cleanly to prevent accidental data loss:

```text
[secureflow-db] ERROR: Target database public schema is not empty (21 existing base tables).
[secureflow-db] ERROR: Restore into an empty database or pass --force to drop and recreate objects.
```

To replace existing tables in place, stop `app` workers first so active connections do not block DDL drops, then pass `--force`:

```bash
# Docker Compose
docker compose stop app
./scripts/restore.sh --compose --force --file backups/secureflow_20261207T120000Z.dump
docker compose run --rm migrate
docker compose up -d app
```

(Pass `--yes` alongside `--force` in non-interactive automation.)

> **Supabase note on `--force`**: Supabase installs managed extensions outside `public` and pre-creates roles owned by `supabase_admin`. Because `scripts/backup.sh` uses `--no-owner --no-privileges` on the database dump and `scripts/restore.sh` omits ownership commands, restoring into a clean database is strongly preferred over `--force` on Supabase.

---

## 3. Handling Prisma Migrations After a Restore

SecureFlow tracks schema history in the `_prisma_migrations` table, which is included in every `pg_dump -Fc` backup.

1. **Inspect migration state immediately after restoring**:

   ```bash
   npx prisma migrate status
   ```

   - **Backup version matches deployed app code**: Prisma reports `Database schema is up to date!`. No migration action is needed.
   - **Backup is from an older SecureFlow release**: Prisma lists one or more pending migrations that were added after the backup was taken.

2. **Apply pending forward migrations before serving traffic**:

   ```bash
   # Direct / Neon / Supabase (requires direct DATABASE_URL)
   npx prisma migrate deploy

   # Docker Compose
   docker compose run --rm migrate
   ```

   > **Important**: Never run `prisma db push` after a restore in production — it bypasses `_prisma_migrations` tracking. Always use `npx prisma migrate deploy`.

3. **Restoring an older image after a failed upgrade**:
   - If you are rolling back both schema and code to an older SecureFlow version (see [Safe Upgrade Guide](./upgrade.md)), restore the pre-upgrade dump into an empty database (or with `--force`) and start the **matching** older container image tag so `_prisma_migrations` and `prisma/schema.prisma` match.
   - If an interrupted migration left a failed row in `_prisma_migrations` inside an older backup, verify whether the migration SQL ran and mark it cleanly:

     ```bash
     npx prisma migrate resolve --rolled-back "<migration_name>"
     npx prisma migrate deploy
     ```

---

## 4. Script Reference

| Script                                              | Purpose                                                                                           | Default Options                                                |
| :-------------------------------------------------- | :------------------------------------------------------------------------------------------------ | :------------------------------------------------------------- |
| [`scripts/backup.sh`](../scripts/backup.sh)         | Creates `.dump` backup via `pg_dump -Fc --no-owner --no-privileges` and verifies archive TOC      | `--dir backups`, `--service db` (with `--compose`)             |
| [`scripts/restore.sh`](../scripts/restore.sh)       | Guards against non-empty DB, restores via `pg_restore --no-owner --no-privileges --exit-on-error` | `--force` adds `--clean --if-exists`; `--yes` skips TTY prompt |
| [`scripts/lib/pg-env.sh`](../scripts/lib/pg-env.sh) | Shared `DATABASE_URL` parser (`PG*` env export) & log scrubber                                    | Sourced automatically by `backup.sh` and `restore.sh`          |
