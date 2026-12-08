---
"secureflow": patch
---

Harden Prisma schema drift and destructive migration CI checks against a throwaway PostgreSQL shadow database: wire `SHADOW_DATABASE_URL` into `prisma.config.ts`, fetch full history in `prisma-drift-check`, detect multi-line destructive DDL statements reliably without silent git-diff skips, and document schema drift & migration safety rules in `docs/safe-migrations.md` and `CONTRIBUTING.md` (#2602).
