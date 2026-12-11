---
"secureflow": minor
---

Enforce `422 Unprocessable Entity` on `Idempotency-Key` payload mismatches, wire `Idempotency-Key` protection into policy import and scan creation endpoints, document the 24-hour expiration window, and add replay/mismatch/expiry tests (#2651).
