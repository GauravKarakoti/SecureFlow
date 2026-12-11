---
"secureflow": minor
---

Ensure all rate-limited API and SSE routes emit `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` on responses plus `Retry-After` on `429` blocks, harden immutable-header response cloning, and document all rate-limit headers in `openapi.yaml` and `docs/api.md` (#2650).
