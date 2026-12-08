---
"secureflow": minor
---

Harden boot-time environment validation in `src/lib/env.ts` with grouped missing/malformed error reporting, PostgreSQL URI checks, secret redaction, generated environment documentation (`docs/environment-variables.md`), and `.env.example` synchronization checks (#2594).
