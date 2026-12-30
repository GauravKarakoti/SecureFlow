---
"secureflow": minor
---

Add PgBouncer transaction-mode connection safety auditor, RLS session-leakage SQL inspector, and direct-connection backup validation wired into `src/lib/db/pool-config.ts` and `src/lib/db/backup.ts`.
