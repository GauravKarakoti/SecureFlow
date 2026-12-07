---
"secureflow": patch
---

Document pinned base image digest updates in `Dockerfile`, strip static source maps before copying into `runner`, optimize non-root ownership and `--chmod=0755` `COPY` layers across `migrator` and `runner`, and exclude non-runtime directories/artifacts from `.dockerignore` (#2537).
