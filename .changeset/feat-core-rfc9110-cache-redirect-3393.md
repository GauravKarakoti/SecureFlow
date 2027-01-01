---
"secureflow": minor
---

Add RFC 9110 strong-vs-weak ETag comparison, `If-Match`/`If-None-Match` precedence (`304` vs `412`), and cross-origin/downgrade redirect credential stripping, integrated into `conditional-preconditions.ts` and `etag.ts`.
