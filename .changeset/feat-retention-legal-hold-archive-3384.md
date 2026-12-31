---
"secureflow": minor
---

Add hierarchical legal-hold cascade exclusions (`ORG`/`INSTALLATION`/`REPOSITORY`/`FINDING`) and SHA-256 + row-ID archive integrity verification prior to `deleteMany`, wired into `cleanup.ts` and `archive.ts`.
