---
"secureflow": minor
---

Harden `docker-compose.yml` for self-hosting with `restart: unless-stopped` on long-running services, env-overridable `mem_limit` defaults, Redis AOF persistence + `redis_data` volume, optional `.env` loading for clean checkouts, and supporting docs and tests (#2646).
