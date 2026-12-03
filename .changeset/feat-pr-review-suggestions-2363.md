---
"secureflow": minor
---

Support multi-line diff range anchoring (`resolveAnchorRange`, `start_line`/`line` on `RIGHT` side), allow concrete single-file suggestions across severities when enabled inside the diff, paginate `listReviewComments` for re-scan duplicate suppression, align `scanEngine.ts` summary fallback when posting batched inline PR review suggestions, and restore missing exports in `src/lib/scanner/gate-config.ts` (#2363).
