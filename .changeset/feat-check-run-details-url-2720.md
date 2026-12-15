---
"secureflow": minor
---

Set `details_url` and append a matching summary footer link across created and updated GitHub Check Runs pointing to the dashboard page for the PR scan (`/dashboard/scans/<id>`, `/dashboard/pull-requests/<id>`, `/dashboard/repositories/<id>`, or `/dashboard`), with safe URL sanitization and clean fallback when base URL configuration is absent (#2720).
