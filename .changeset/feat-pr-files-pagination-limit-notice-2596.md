---
"secureflow": minor
---

Paginate pull request file retrieval up to GitHub's 3,000-file PR files API limit, retry transient pagination failures before surfacing errors, and clearly mark Check Run summaries and PR comments as partial scans when the limit is hit (#2596).
