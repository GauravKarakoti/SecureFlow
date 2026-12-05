---
"secureflow": minor
---

Add deterministic outbound webhook replay-nonce guard and dual-secret signature verifier (`src/lib/webhooks/outbound-replay-guard.ts`) wired into `src/lib/webhooks/outbound-dispatcher.ts` and `src/lib/webhooks/outbound-signature.ts`.
