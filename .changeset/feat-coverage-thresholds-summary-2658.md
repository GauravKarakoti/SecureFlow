---
"secureflow": patch
"secureflow-cli": patch
---

Enforce Vitest coverage thresholds for both the root app and `packages/cli`, add `scripts/write-coverage-summary.mjs` to publish per-package coverage tables to `$GITHUB_STEP_SUMMARY` cleanly on forked PRs without secrets, and document thresholds in `CONTRIBUTING.md` (#2658).
