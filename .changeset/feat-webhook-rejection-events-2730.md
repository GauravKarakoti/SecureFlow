---
"secureflow": minor
---

Record one-way hashed security events for rejected GitHub webhook signatures without storing payload content, rate limit event writes to prevent DB flooding, trigger configurable threshold probing alerts, and display rejection counts and events on `/admin/security` (#2730).
