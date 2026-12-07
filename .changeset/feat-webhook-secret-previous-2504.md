---
"secureflow": minor
---

feat(webhooks): support zero-downtime GitHub webhook secret rotation without additional environment variables via comma/newline-separated secret rings in `GITHUB_WEBHOOK_SECRET` / `GITHUB_WEBHOOK_SECRET_FILE`, automatic Redis grace-window syncing, constant-time multi-secret verification, and warn-level `previous` audit logging (#2504).
