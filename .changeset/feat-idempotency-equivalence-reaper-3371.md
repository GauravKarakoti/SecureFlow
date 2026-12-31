---
"secureflow": minor
---

Add RFC-8259 HTTP JSON structural-equivalence normalizer (omitting `undefined` object keys, handling `BigInt`/`Date`, guarding cycles/depth) and expired-lease zombie reaper wired into `src/lib/idempotency/request-guard.ts` and `src/lib/idempotency/idempotency-store.ts`.
