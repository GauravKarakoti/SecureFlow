---
"secureflow": patch
---

Extend `scripts/verify-openapi.ts` and `scripts/verify-openapi.test.ts` to verify bidirectional path and HTTP method parity between `src/app/api` route handlers and `openapi.yaml`, document `/api/baseline/rerun`, `/api/dashboard/severity-trend`, `/api/preferences/locale`, `/api/privacy/export`, `/api/privacy/account`, and `/api/setup/check` in `openapi.yaml`, and regenerate `@secureflow/api-client` schema types (#2545).
