---
"secureflow": patch
---

Enforce supported Node.js LTS versions consistently (`>=22.0.0`, Node 22 LTS and 24 LTS) across `.nvmrc`, root and CLI `package.json` `engines`, CI test/CLI matrices, README documentation, and `scripts/check-node-versions.mjs` (#2724).
