---
"secureflow": minor
---

Track active user session metadata (`createdAt`, `lastSeenAt`, approximate `userAgent`, masked `/24` or `/48` `ipPrefix`), enforce immediate session revocation checks on subsequent requests in `src/auth.ts`, and add active session management UI + `/api/settings/sessions` endpoints with Revoke and Sign out everywhere actions (#2729).
