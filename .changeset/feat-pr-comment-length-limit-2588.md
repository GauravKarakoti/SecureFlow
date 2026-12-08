---
"secureflow": minor
---

Enforce a 1,536-byte safety margin (`SAFE_PR_COMMENT_BYTES = 64,000`) under GitHub's 65,536-byte PR comment limit, sort findings so `CRITICAL` and `HIGH` are retained first when truncating, measure exact final UTF-8 bytes including the omission notice, and include a dashboard link in truncation notices (#2588).
