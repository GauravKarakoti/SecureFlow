---
"secureflow": minor
---

Enforce automatic SHA-256 hash chaining on all Prisma AuditLog writes, verify full multi-batch chains in `npm run audit:verify`, add `npm run audit:backfill` for pre-chain rows, and document the migration and verification workflow (#2511).
