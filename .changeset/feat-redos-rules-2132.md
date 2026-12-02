---
"secureflow-app": minor
---

Add deterministic ReDoS (`SEC_REDOS`, `CWE-1333`) static analysis for JavaScript/TypeScript regex literals and `RegExp(...)` plus Python `re` patterns in added PR lines, enforced under strict pattern length, AST node, and time budgets.
