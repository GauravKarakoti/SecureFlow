---
"secureflow": minor
---

Sanitize LLM-generated PR comment and inline review comment strings before rendering (`sanitizeModelCommentMarkdown`) so `@user` and `@org/team` mentions are disarmed, raw HTML tags/scripts are removed, only `https://` links are allowed, and normal Markdown lists and inline code continue rendering cleanly (#2587).
