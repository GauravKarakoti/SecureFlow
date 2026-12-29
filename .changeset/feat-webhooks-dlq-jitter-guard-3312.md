---
"secureflow": minor
---

Add HTTP-status DLQ failure classifier and deterministic jittered exponential-backoff schedule verifier, wired into `src/lib/webhooks/dlq-classifier.ts` and `src/lib/webhooks/outbound-backoff-verifier.ts`.
