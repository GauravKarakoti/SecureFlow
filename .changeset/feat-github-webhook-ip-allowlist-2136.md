---
"secureflow": minor
---

Add opt-in `GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED` setting to fetch and cache GitHub's `/meta` webhook IPv4/IPv6 CIDR ranges on a schedule with last-good fallback, reject non-GitHub requests before body parsing using `TRUSTED_PROXY_HOP_COUNT`/`TRUSTED_PROXY_IPS`, and log rejections in delivery diagnostics (`IP_NOT_ALLOWED`).
