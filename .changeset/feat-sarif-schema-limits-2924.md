---
"secureflow-cli": patch
---

Enforce OASIS SARIF 2.1.0 schema compliance (via Ajv), rule descriptor metadata (`id`, `help`, `helpUri`, and `CWE-*` tags), location normalization, and result-count/byte-size truncation (keeping highest-severity findings with documented truncation notes) across both GitHub Code Scanning and CLI SARIF exports, with CI verification (`npm run verify:sarif`).
