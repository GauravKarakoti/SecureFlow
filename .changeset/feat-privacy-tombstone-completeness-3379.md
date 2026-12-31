---
"secureflow": minor
---

Add multi-store GDPR/CCPA erasure completeness audit and TTL-bounded tenant tombstone registry (`createErasureTombstoneRegistry`) preventing post-erasure writes/exports, integrated into `installation-erasure.ts` and `export-manifest.ts`.
