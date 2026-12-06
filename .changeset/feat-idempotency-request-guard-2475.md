---
"secureflow": minor
---

Add deterministic request fingerprint and atomic idempotency state machine (`src/lib/idempotency/request-guard.ts`) wired into `src/app/api/findings/bulk-remediate/route.ts` and `src/app/api/webhooks/github/route.ts`.
