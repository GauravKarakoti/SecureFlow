---
"secureflow-cli": patch
---

Clarify the local stdio MCP server input-filtering contract: remove unused HMAC proof generation and the `ARMORIQ_PROOF_SIGNING_KEY` requirement, remove unsupported `intentToken` fields from tool schemas, and explicitly reject `intentToken` arguments with an actionable error.
