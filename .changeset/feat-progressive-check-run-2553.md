---
"secureflow": minor
---

Create a `queued` GitHub Check Run upon webhook acceptance, update it through `in_progress` scan stages with rate-limit backoff/debouncing, and conclude with clear messages on completion, failure, or timeout (#2553).
