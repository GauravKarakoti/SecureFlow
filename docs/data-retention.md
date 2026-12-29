# Data Retention

> _"The Professor never keeps evidence longer than the plan needs it."_

SecureFlow scans other people's private code. This document states how long it
keeps what, why, and how to run the purge.

---

## Why this exists

Every table SecureFlow writes used to grow forever. `AuditLog`, `WebhookEvent`,
`ScanResult` and `Finding` had no purge path in normal operation — cascades only
fire when a `Repository` or `User` is deleted, which does not happen on a live
install.

The row that matters most is `Finding.codeSnippet`. It stores a verbatim excerpt
of a customer's source, taken from a pull request diff, retained indefinitely.
`maskSecrets()` scrubs the secret formats it recognises, but it is a regex
allowlist — anything it has no pattern for is stored in plaintext.

An unbounded permanent archive of other people's private code is a liability,
not a feature. Beyond that:

- There was no answer to "how long do you keep our code?" in a security review.
- GDPR storage limitation (Art. 5(1)(e)) expects a stated, bounded retention
  period. `AuditLog.userId` and `AuditLog.metadata` are personal data.
- Dashboard and leaderboard aggregates get slower every week they accumulate.

---

## The policy

| Data                              | Variable                       | Default  | What happens           |
| --------------------------------- | ------------------------------ | -------- | ---------------------- |
| Finding code snippets             | `FINDING_SNIPPET_REDACT_DAYS`  | 90 days  | **Redacted**, row kept |
| Webhook delivery records          | `WEBHOOK_EVENT_RETENTION_DAYS` | 30 days  | Deleted                |
| Scan results (and their findings) | `SCAN_RESULT_RETENTION_DAYS`   | 180 days | Deleted                |
| Audit log entries                 | `AUDIT_LOG_RETENTION_DAYS`     | 365 days | Deleted                |

### Why snippets are redacted, not deleted

This is the important half of the design. The snippet expires long before the
finding does, which decouples **how long we keep the evidence** from **how long
we keep your code**.

After 90 days a finding still records its type, severity, file location and
fingerprint — so trend data, triage decisions and the leaderboard all survive —
but `codeSnippet` is replaced with `[REDACTED — retention policy]`. Honouring a
short code-retention window therefore does not destroy the security history.

### What is never purged

**Findings whose triage status is still `OPEN`.** A finding a reviewer has not
finished with is live work, and the snippet is the thing they are looking at.
These are excluded from redaction by fingerprint until they are resolved or
dismissed.

### Queue job payloads (Redis)

The table above covers Postgres. Redis holds a second copy of every webhook
delivery for as long as BullMQ keeps its job, and a webhook job carries the full
payload (pull request title, author login, repository details). BullMQ keeps
finished jobs indefinitely unless told otherwise, so this was unbounded too.

The `github-webhooks` queue now keeps **completed jobs for 24 hours** and
**failed jobs for 48 hours**, the same windows the scan and SBOM queues use
(constants in `src/lib/queue/webhookQueue.ts`). These are not the replay guard:
a completed delivery is recorded in `WebhookEvent`, which the worker checks
first, and a failed delivery is kept in the dead-letter queue for as long as an
operator needs it. A failed job also no longer blocks GitHub's "Redeliver", which
replaces it.

### Why these numbers

- **Webhook events, 30 days.** The rows exist for delivery idempotency. GitHub
  does not redeliver beyond a few days, so a month is already generous.
- **Scan results, 180 days.** Scan history feeds the risk trend and the
  leaderboard; six months keeps those meaningful. Attached findings go with the
  scan via the existing `onDelete: Cascade`.
- **Audit log, 365 days.** Long enough for an annual compliance review, bounded
  enough to be a real answer.
- **Snippets, 90 days.** Long enough that a stale PR can still be reviewed with
  full context, short enough that the archive is not indefinite.

---

## Running the purge

```bash
npm run retention                      # dry run — reports, writes nothing
npm run retention -- --apply           # perform the purge
npm run retention -- --only=auditLog   # one target (repeatable)
npm run retention -- --days=60         # override every retention window for this run
npm run retention -- --batch-size=200  # smaller statements
npm run retention -- --help
```

**Dry run is the default.** This deletes production data; opting into that
should be an explicit act, not the consequence of forgetting a flag. Always run
without `--apply` first and read the report:

```
SecureFlow data retention — DRY RUN — nothing was written
Started 2026-08-16T12:00:00.000Z

  • findingSnippet (older than 90d, before 2026-05-18T…): would redact 500 row(s) (more remain — run again)
  • webhookEvent (older than 30d, before 2026-07-17T…): would delete 128 row(s)
  • scanResult (older than 180d, before 2026-02-17T…): would delete 0 row(s)
  • auditLog (older than 365d, before 2025-08-16T…): would delete 0 row(s)

Total affected: 628

Re-run with --apply to perform the purge.
```

**Overriding the window.** `--days=<n>` applies one retention period to every
target for that run, taking precedence over the per-target environment variables
and `DATA_RETENTION_DAYS`. It must be a whole number between 1 and 3650. Combine
it with `--only` to change a single table, e.g.
`npm run retention -- --only=webhookEvent --days=7 --apply`.

### Exit codes

| Code | Meaning                                              |
| ---- | ---------------------------------------------------- |
| `0`  | Success                                              |
| `1`  | One or more targets failed, or the run itself failed |
| `2`  | Bad arguments or invalid retention configuration     |

A failing target does not stop the others — one problematic table should not
prevent the rest from being cleaned up. The failure is reported per target and
reflected in the exit code.

### Batching

Deletions run in batches of 500 by default, capped at 200 batches per target per
run. A first run against a table that has been growing for a year will report
`more remain — run again` rather than taking a long lock or pulling the whole
table into memory. Run it repeatedly until it reports nothing remaining.

### Scheduling

Any cron-capable scheduler works. Daily, off-peak:

```cron
0 3 * * *  cd /app && npm run retention -- --apply >> /var/log/secureflow-retention.log 2>&1
```

As a GitHub Actions workflow, or a platform scheduled job, the shape is the
same: run the command, let the exit code decide whether to alert.

### Auditability

Every applied run writes an `AuditLog` row with `action = "RETENTION_PURGE"`
recording what it removed, so the purge is itself auditable. Dry runs do not —
a report of what _would_ happen is not an event, and writing one would pollute
the table being purged.

---

## Configuration

Windows are read from the environment and **validated on load**. A variable that
is set but unusable throws rather than falling back to the default:

```
Retention configuration error: AUDIT_LOG_RETENTION_DAYS must be a whole number of days, got "forever".
```

Someone who tried to configure this and got it wrong should be told, not
silently given the default period. Accepted values are whole numbers between 1
and 3650 days.

An **unset** variable takes the default from the table above — that is the
normal case and is not an error.

### Self-Hosted Finding and Audit Log Retention (`DATA_RETENTION_DAYS`)

For self-hosters wishing to bound the retention of both `Finding` and `AuditLog` rows simultaneously, SecureFlow supports `DATA_RETENTION_DAYS` (off by default):

```env
DATA_RETENTION_DAYS=90
```

- When unset: retention deletion is disabled.
- When set: older findings and audit logs can be cleaned up in batches via CLI (`npm run retention -- --apply`).
- **Dry-run mode**: `npm run retention` reports counts of affected records and deletes nothing.
- **Safety guarantee**: The cleanup never touches users, repositories, or policies.

---

## Archiving Before Deletion (Audit Evidence)

By default, purged records are permanently removed from the database (`RETENTION_ARCHIVE_DIR` is unset). Teams that must retain compliance or audit evidence can opt in to writing purged `Finding` and `AuditLog` records as masked, gzip-compressed JSON Lines (`.jsonl.gz`) files **before** deletion runs.

### Enabling archiving

Set `RETENTION_ARCHIVE_DIR` or pass `--archive-dir=<path>` when running retention:

```bash
RETENTION_ARCHIVE_DIR=/var/backups/secureflow-retention npm run retention -- --apply
# or explicitly on the CLI:
npm run retention -- --apply --archive-dir=/var/backups/secureflow-retention
```

### How it works

1. **Off by default**: When `RETENTION_ARCHIVE_DIR` is unset or empty (and `--archive-dir` is omitted), no archive files are created. Dry runs (`--dry-run` / default) never write archive files.
2. **Secret masking**: Before serialization, string values (including `codeSnippet`, `explanation`, `remediation`, and `AuditLog.metadata`) are passed through SecureFlow's secret masker (`maskFindingText`), and sensitive credential fields are replaced with `[REDACTED_BY_THE_PROFESSOR]`.
3. **Write-before-delete guarantee**: Each batch is compressed to UTF-8 JSONL (`gzipSync`) and atomically renamed (`.tmp` → `.jsonl.gz`) in the target directory **before** any `deleteMany` statement executes. If writing the archive fails (permissions, full disk, invalid path), deletion is aborted for that batch so records remain in the database.

### Archive file format (`.jsonl.gz`)

Each line in the decompressed `.jsonl` stream is a JSON envelope:

```json
{"recordType":"finding","archivedAt":"2026-08-16T12:00:00.000Z","retentionCutoff":"2026-05-18T12:00:00.000Z","data":{"id":"...","scanResultId":"...","type":"Secret","severity":"HIGH","fileLocation":"src/config.ts","codeSnippet":"const apiKey = \"[REDACTED_BY_THE_PROFESSOR]\";","fingerprint":"..."}}
{"recordType":"auditLog","archivedAt":"2026-08-16T12:00:00.000Z","retentionCutoff":"2026-05-18T12:00:00.000Z","data":{"id":"...","action":"POLICY_UPDATE","resource":"policy-1","decision":"ALLOW","timestamp":"2026-05-01T10:00:00.000Z"}}
```

### Restoring from Archive

Inspect archived evidence without touching the live database:

```bash
# Count archived records by type
gzip -dc /var/backups/secureflow-retention/*.jsonl.gz | jq -r '.recordType' | sort | uniq -c

# Filter archived audit logs for a specific actor or timeframe
gzip -dc /var/backups/secureflow-retention/retention-audit-logs-*.jsonl.gz \
  | jq 'select(.recordType == "auditLog") | .data'
```

To restore rows into PostgreSQL for audit review or recovery (note that secret values remain permanently masked with `[REDACTED_BY_THE_PROFESSOR]`):

1. **Extract `AuditLog` rows** to CSV/JSON or insert via Prisma/`psql`:

   ```bash
   gzip -dc /var/backups/secureflow-retention/*.jsonl.gz \
     | jq -c 'select(.recordType == "auditLog") | .data' \
     > restored-audit-logs.jsonl
   ```

   Import idempotently with a one-off Node/Prisma script (skipping duplicate IDs):

   ```bash
   npx tsx -e '
   import fs from "node:fs";
   import prisma from "./src/lib/prisma";
   const rows = fs.readFileSync("restored-audit-logs.jsonl", "utf8")
     .trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
   await prisma.auditLog.createMany({ data: rows, skipDuplicates: true });
   console.log("Restored", rows.length, "auditLog rows");
   '
   ```

2. **Extract `Finding` rows** (ensure the parent `ScanResult` row still exists or restore parent scans first if restoring into the live `Finding` table):

   ```bash
   gzip -dc /var/backups/secureflow-retention/*.jsonl.gz \
     | jq -c 'select(.recordType == "finding") | .data' \
     > restored-findings.jsonl
   ```

   Or load archived `.jsonl.gz` evidence directly into an isolated read-only audit database / compliance warehouse (`CREATE TABLE archived_evidence (payload jsonb);` + `\copy`) so historical evidence never interferes with live retention windows.

---

## Handling an erasure request

Users can self-service data requests directly from **Dashboard → Settings → Privacy** (`GET /api/privacy/export` and `DELETE /api/privacy/account`), which exports all user-scoped records without secrets and performs idempotent transactional erasure, audit anonymization, session/token revocation, and personal GitHub App installation disconnection.

To remove one user's data manually on operator request:

1. **Their repositories and everything under them** — deleting the `User` row
   cascades to `Repository` → `PullRequest` → `ScanResult` → `Finding`, and to
   `Account`, `Session`, `UserRole` and `UserPolicyToggle`.

   ```sql
   DELETE FROM "User" WHERE id = '<user-id>';
   ```

2. **Their audit log entries** — `AuditLog.userId` has no foreign key, so it is
   not covered by the cascade and must be handled explicitly. Prefer
   anonymisation over deletion when the entries are needed for security
   record-keeping:

   ```sql
   UPDATE "AuditLog" SET "userId" = NULL WHERE "userId" = '<user-id>';
   ```

3. **Their code snippets specifically**, without removing the account, can be
   redacted ahead of the normal window by temporarily lowering
   `FINDING_SNIPPET_REDACT_DAYS` and running `--only=findingSnippet --apply`.

Record the request and what was done — the purge job's own audit rows do not
cover a manual erasure.

### Installation Offboarding (Admin Export & Signed Erasure Receipt)

When an entire organization or GitHub App installation leaves SecureFlow, use the two-step workflow in **Admin → Installation Settings** (backed by `exportInstallationArchive()` and `eraseInstallationData()` in `src/lib/privacy/installation-erasure.ts`):

1. **Export (`POST /api/admin/installations/<id>/export`)**: Requires confirmation `EXPORT <installationId>`, records `INSTALLATION_DATA_EXPORTED` in `AuditLog`, and downloads a secret-masked archive with a SHA-256 manifest.
2. **Erase (`POST /api/admin/installations/<id>/erase`)**: Requires separate confirmation `ERASE <installationId>`, transactionally deletes all installation- and repository-scoped Postgres tables, purges Redis and in-memory scan/webhook/audio caches, removes queued/DLQ BullMQ jobs, clears `backup_index_records` (and optional `BACKUP_INDEX_PATH` manifest entries), records `INSTALLATION_DATA_ERASED`, and issues an **HMAC-SHA256 signed deletion receipt** containing counts per data category and `deletedAt` with zero sensitive payloads.

#### What cannot be erased during installation offboarding (and why)

- **Immutable & hash-chained audit records (`AuditLog`, `AuditEventLedger`)**: `AuditLog` entries form a contiguous SHA-256 hash chain (`previousHash -> entryHash`) verified by `npm run audit:verify`, and `AuditEventLedger` is an append-only Merkle ledger. Deleting rows inside either chain would corrupt global tamper-evidence across the deployment. Neither table stores source snippets or credentials.
- **Compliance proof logs (`ArmorIQEnforcementLog`)**: Immutable cryptographic proof entries (`proofHash`, `signature`) remain intact while `scanJobId` and `findingId` are set to `NULL`.
- **Anonymized security telemetry (`SecurityEvent`)**: Stores one-way hashed probing metadata (`sourceHash`) with no customer source code or secrets.
- **Historical offline backup dumps (`backups/*.dump`)**: Point-in-time binary `pg_dump` files on backup storage are immutable until rotated/expired; the backup index catalog (`backup_index_records` / `BACKUP_INDEX_PATH`) is erased immediately, and operators must re-verify or re-apply signed erasure receipts if restoring an older snapshot.
