# Tamper-Evident Audit Log Hash Chain

SecureFlow chains `AuditLog` records cryptographically using SHA-256 so any direct database edit or deletion of a chained entry is detectable.

## How It Works

1. **Deterministic Hashing (`src/lib/audit/hash-utils.ts`, `src/lib/audit/audit-chain.ts`)**:
   - The first chained entry links from the genesis constant `AUDIT_LOG_GENESIS_HASH` (`sha256("SECUREFLOW_AUDIT_LOG_GENESIS")`).
   - Each subsequent entry links its `previousHash` to the prior row's `entryHash` and computes `entryHash = sha256(previousHash|timestamp|action|resource|decision|userId|canonicalJson(metadata))`.
2. **Automatic Chaining on Write**:
   - `writeChainedAuditLog()` acquires a PostgreSQL transaction-scoped advisory lock (`pg_advisory_xact_lock`) to serialize concurrent writes.
   - `src/lib/prisma.ts` also extends `auditLog.create` and `auditLog.createMany` so any direct Prisma audit write automatically receives `previousHash` and `entryHash` when `entryHash` is omitted.
3. **Verification (`scripts/verify-audit-chain.ts`, `/api/admin/audit/verify`)**:
   - Run `npm run audit:verify` (`tsx scripts/verify-audit-chain.ts`) to walk every chained batch in chronological order (`timestamp ASC, id ASC`) and exit with status `1` on the first mismatch, printing the broken entry ID, expected hash, actual hash, and reason.
   - Optional flags: `--cursor=<cursor>`, `--limit=<n>`, `--single-batch`.

## Handling Existing Rows After Migration `20261113075052`

The Prisma schema migration (`prisma/migrations/20261113075052/migration.sql`) adds nullable `previousHash` and `entryHash` columns plus an index on `AuditLog(entryHash)` so zero-downtime deployment succeeds on populated tables:

- **Default zero-rewrite behavior**: Pre-migration rows retain `previousHash = NULL` and `entryHash = NULL`. New writes start a chain anchored at `AUDIT_LOG_GENESIS_HASH`, and `verifyAuditChain` skips unchained legacy rows.
- **Retroactive sealing (`npm run audit:backfill`)**:
  - Preview what would be sealed (no writes): `npm run audit:backfill`
  - Seal a purely unchained table in chronological order: `npm run audit:backfill -- --apply`
  - Re-anchor a mixed table (legacy unchained rows + newer chained rows) into a single unbroken chain from genesis: `npm run audit:backfill -- --apply --rechain-all`
  - Re-verify the sealed chain: `npm run audit:verify`

## External Signed Checkpoints & Offline Verification

To defend against an attacker with direct database write access rewriting the entire chain, see [Signed Audit Checkpoints & Offline Verification](./audit-signed-checkpoints.md) (`npm run audit:checkpoint` and `npm run audit:verify-export`).
