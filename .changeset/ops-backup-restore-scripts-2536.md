---
"secureflow": patch
---

Add `scripts/backup.sh`, `scripts/restore.sh`, and `docs/backup-restore.md` (linked from `README.md`) covering Docker Compose and managed Postgres (Neon/Supabase) backups, credential-safe `pg_dump`/`pg_restore`, empty-database restores, and post-restore Prisma migration handling (#2536).
