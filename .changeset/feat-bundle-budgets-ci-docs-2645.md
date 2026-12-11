---
"secureflow": minor
---

Harden `scripts/check-bundle-budgets.ts` to filter first-load `.js`/`.mjs` chunks, fail cleanly when build manifests or configured routes are missing, write `$GITHUB_STEP_SUMMARY` tables, print remediation guidance, align `bundle-budget.json` routes with `src/app/` (`/login`), and expand docs and tests (#2645).
