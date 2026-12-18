---
"secureflow": minor
---

Add Telegram Bot API as a chat alert destination with encrypted bot token and chat ID storage, sanitized alert formatting (severity, repository, pull request link, and rule name without secrets or code snippets), HTTP 429 retry/backoff handling, invalid credential error reporting, and a Settings UI test-message workflow (#2842).
