---
"secureflow": minor
---

Add deterministic Azure Bicep and ARM JSON IaC security rules flagging public blob access, HTTP endpoints, missing/weak TLS versions, and unencrypted secret parameters while ignoring `@secure()` / `securestring` parameters and skipping malformed templates (#2847).
