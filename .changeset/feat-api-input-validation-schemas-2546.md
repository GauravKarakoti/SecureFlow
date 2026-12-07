---
"secureflow": minor
---

Add shared Zod request schemas (`src/lib/validation/schemas.ts`) and unified multi-source validation (`validateRequest` in `src/lib/middleware/validate.ts`) returning standard HTTP `400 BAD_REQUEST` errors with field-level `details` across migrated public API routes, with consistent strict unknown-field handling documented in `docs/api.md` (#2546).

