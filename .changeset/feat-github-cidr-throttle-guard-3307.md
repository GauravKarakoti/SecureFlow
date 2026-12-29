---
"secureflow": minor
---

Add CIDR-aware webhook IP allowlist safety validator and HTTP-date/header-aware secondary rate-limit governor, wired into `src/lib/github/webhook-ip-allowlist.ts` and `src/lib/github/throttling.ts`.
