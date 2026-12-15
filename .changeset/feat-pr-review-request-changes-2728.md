---
"secureflow": minor
---

Add opt-in `requestChangesOnCritical` / `pullRequestReview` mode (off by default) to submit `REQUEST_CHANGES` PR reviews on `CRITICAL` findings and automatically dismiss only SecureFlow's own earlier review once findings are resolved, enforce strict marker/author checks against dismissing human reviews, wire PR review synchronization into the background webhook worker, add a repository toggle in `/dashboard/settings`, and document required `pull_requests: write` permissions (#2728).
