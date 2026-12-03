---
"secureflow": minor
---

Refactor `GET /api/health` to a dependency-free liveness probe, add `GET /api/ready` with Prisma `SELECT 1` and required env checks (`*_FILE` supported), move authenticated component status to `GET /api/status`, configure Docker Compose and Helm `readinessProbe`/`livenessProbe` on `/api/ready` and `/api/health`, and document all probes in `openapi.yaml`, generated API client, and `docs/api.md` (#2362).
