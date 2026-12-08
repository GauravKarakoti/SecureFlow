---
"secureflow-cli": minor
---

Add `secureflow remediate <finding-id>`, which shows an AI-generated fix as a diff and changes nothing by default. `--apply` is an explicit opt-in that runs `git apply --check` and then `git apply`; patches are rejected unless they touch one existing in-repo file, avoid sensitive paths, stay within 5 hunks and 60 changed lines, and add nothing that looks like a secret. Generated code is never executed (#1709).
