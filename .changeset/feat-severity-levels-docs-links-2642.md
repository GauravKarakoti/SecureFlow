---
"secureflow": minor
---

Add `docs/severity-levels.md` (registered in `docs/.vitepress/config.ts`) and an in-app `#severity-levels` guide section in `src/app/docs/page.tsx` defining `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, and `NONE` with concrete examples and exact `SecureFlow Scan` Check Run conclusion rules (`failure`, `action_required`, `success`, `neutral`); link to the guide from Dashboard Findings, Dashboard Policies, and PR comment footers (`src/lib/github/scan-report.ts`) (#2642).
