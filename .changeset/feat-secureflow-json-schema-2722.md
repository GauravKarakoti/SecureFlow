---
"secureflow": minor
"secureflow-cli": minor
---

Generate `public/schema.json` directly from `secureFlowConfigSchema` via Zod v4 (`npm run schema:generate`), enforce schema freshness in CI (`npm run schema:check`), document `$schema` and VS Code `json.schemas` autocomplete setup, and test valid and invalid `.secureflow.json` samples against the generated JSON Schema (#2722).
