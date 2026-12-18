---
"secureflow": minor
---

Inspect `Jenkinsfile`, `.circleci/config.yml`, `azure-pipelines.yml`, and `.travis.yml` CI pipeline definitions for plaintext credentials in environment/variable blocks, embedded tokens in scripts, and unsafe pipe-to-shell steps while exempting each CI system's native secret-store references (#2839).
