---
"secureflow": minor
---

Add SAML/OIDC SSO assertion clock-skew verifier and sliding idle/absolute session ceiling guard, wired into `src/lib/auth/sso.ts` and `src/lib/auth/idle-timeout.ts`.
