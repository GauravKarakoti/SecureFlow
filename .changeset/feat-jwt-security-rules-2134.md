---
"secureflow-app": minor
---

Add deterministic JWT misuse detection rules covering missing verification, insecure `none` algorithm, hardcoded/short signing secrets, and configurable excessive/missing token expirations for `jsonwebtoken` and `PyJWT`.
