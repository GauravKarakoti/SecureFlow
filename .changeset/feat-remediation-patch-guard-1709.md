---
"secureflow": minor
---

Add guard rails to AI remediation patch generation (#1709): secrets are masked and input size is bounded before anything reaches the provider, hostile code or descriptions and sensitive target paths (`.env`, CI, keys, VCS) fail closed without a model call, and generated patches are rejected unless they are a small single-file unified diff for the finding's own file (`src/lib/patch/remediation-guard.ts`).
