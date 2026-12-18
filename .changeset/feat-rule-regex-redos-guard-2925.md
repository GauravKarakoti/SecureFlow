---
"secureflow-cli": patch
---

Audit and rewrite catastrophic/polynomial regular expressions across deterministic security rules, add a TypeScript AST safe-regex CI linter (`npm run lint:regex`), add a `worker_threads` / per-rule timeout guard (`src/lib/rules/rule-guard.ts`) that skips and reports slow rules without stalling scans, and add adversarial fuzz tests for every deterministic rule module.
