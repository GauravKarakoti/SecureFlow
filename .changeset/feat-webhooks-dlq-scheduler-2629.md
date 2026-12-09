---
"secureflow": minor
---

Add deterministic DLQ exponential-jitter backoff scheduler and poison-message circuit-tripper (`src/lib/webhooks/dlq-scheduler.ts`) wired into `src/lib/webhooks/dlq.ts`.
