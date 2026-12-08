---
"secureflow": minor
---

Add deterministic light and dark compressed Playwright visual regression baselines for Mission Control, Findings, Defense Strategy, and Vault Logs (`e2e/__screenshots__/` via `scripts/compress-screenshots.mjs`), trigger `.github/workflows/visual-regression.yml` automatically on UI PRs with diff-report artifact uploads, and document the baseline update workflow in `CONTRIBUTING.md` (#2606).
