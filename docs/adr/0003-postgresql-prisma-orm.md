# ADR-0003: PostgreSQL & Prisma ORM Persistence Layer

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decision Owners:** SecureFlow Data & Platform Maintainers

## Context

SecureFlow stores relational security state—users, repositories, pull requests, scan jobs, immutable historical scan verdicts, findings with triage decisions, policy templates, and HMAC hash-chained audit logs (`AuditLog`). Queries require strong relational consistency across Next.js Server Components, API Route Handlers, and BullMQ workers, safe schema evolution without downtime, and support for field-level encryption at rest.

## Decision

Use **PostgreSQL** (PostgreSQL 16+) accessed through **Prisma ORM** (`prisma/schema.prisma`, `src/lib/prisma.ts`) configured with the `@prisma/adapter-pg` driver adapter and pooled `pg` connections (`src/lib/db/pool-config.ts`):

- **Schema & Migrations (`prisma/schema.prisma`, `prisma/migrations/`):** Managed explicitly through Prisma Migrate, guarded in CI against uncommitted drift (`npm run db:check-drift`) and unsafe destructive DDL (`npm run db:check-migration-safety`) following Expand-and-Contract (`docs/safe-migrations.md`).
- **Centralized Client Hooks (`src/lib/prisma.ts`):** Wraps database reads/writes for transparent finding field encryption/decryption (`src/lib/security/finding-encryption.ts`), audit hash-chain preparation (`src/lib/audit/hash-utils.ts`), and `BigInt.prototype.toJSON` serialization for large GitHub repository and PR IDs.
- **Zero-DB Mock Mode (`NEXT_PUBLIC_MOCK_DB`):** Provides an in-memory mock Prisma proxy inside `src/lib/prisma.ts` so UI contributors and Playwright E2E/visual tests can exercise dashboard views cleanly without provisioning PostgreSQL.

## Alternatives Considered

- **Document / NoSQL Store:** Rejected because repository memberships, PR-to-scan-to-finding ownership queries, triage history, and relational foreign keys map directly to relational tables and transactional writes.
- **Raw SQL Query Builder Without Schema Migrations:** Rejected because generated Prisma types catch schema/query mismatches at compile time across both web routes and background workers.

## Consequences

### Positive

- End-to-end static typing from `prisma/schema.prisma` through API responses and React UI props.
- Consistent pooling (`DATABASE_POOL_URL` vs direct `DATABASE_URL`) compatible with managed Postgres (Neon/Supabase) and Docker/Kubernetes Postgres.
- Safe CI guards catch schema drift and unreviewed column/table drops before deploy.

### Trade-offs & Mitigations

- Contributors editing `prisma/schema.prisma` must generate and commit SQL migrations (`npm run db:migrate`); documented clearly in `CONTRIBUTING.md`.
- BigInt columns returned directly to JSON serializers require explicit conversion (`BigInt.prototype.toJSON` configured once in `src/lib/prisma.ts`).

## Related Files & References

- `prisma/schema.prisma`, `prisma.config.ts`, `src/lib/prisma.ts`, `src/lib/db/pool-config.ts`
- [Safe Database Migrations](../safe-migrations.md)
- [Database Backup & Restore Guide](../database-backup-restore.md)
