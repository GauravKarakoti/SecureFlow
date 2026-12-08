---
"secureflow": minor
---

Update `.devcontainer` to auto-start the dev server cleanly on container boot via `postStartCommand` (`.devcontainer/start-dev.sh`), ensure `packages/cli` dependencies and build are installed in `post-create.sh`, validate `.env.example`-derived no-secret configuration cleanly at boot, and document Dev Container / Codespaces usage in `README.md` (#2593).
