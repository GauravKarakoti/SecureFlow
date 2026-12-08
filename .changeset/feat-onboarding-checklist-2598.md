---
"secureflow": minor
---

Persist onboarding checklist dismissal per user (`User.onboardingDismissed`) with a dedicated Prisma migration and `dismissOnboardingChecklist` server action, replace the broken `/docs/runbook.md` route and `/setup` repository action link with valid destination routes (`/dashboard/repositories?connect=true`, `/docs#getting-started`, `/docs#security-overview`, `/docs#scanning`), and expand onboarding state/link tests (#2598).
