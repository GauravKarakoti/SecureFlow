---
"secureflow": minor
---

Add trusted proxy `X-Forwarded-*` origin verifier (blocking host smuggling, CRLF injection, and invalid schemes) and stale-claim / MFA step-up clearance enforcement, integrated into `clearance.ts` and `validate.ts`.
