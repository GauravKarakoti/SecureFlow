---
"secureflow": minor
---

Add dedicated `.github/workflows/lighthouse.yml` CI workflow targeting web/UI PRs (skipping docs-only changes), include `/` and `/login` in `lighthouse-budget.json`, add `lighthouserc.json`, support `--strict` manifest enforcement and `.lighthouseci/summary.md` output in `scripts/lighthouse-summary.ts`, upload CI artifacts, and update `CONTRIBUTING.md` and tests (#2644).
