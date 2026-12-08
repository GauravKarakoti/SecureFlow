---
"secureflow": patch
---

Harden production session cookie defaults (`Secure`, `HttpOnly`, `SameSite=Lax`) and add cross-origin CSRF protection in edge middleware and server actions with regression tests (#2604).
