---
"secureflow": patch
---

Document same-repo vs. fork pull request behavior in `docs/fork-pull-requests.md`, prevent external fork PR senders from claiming unlinked base repositories via lazy-linking in `worker.ts`, reinforce the `UNTRUSTED DATA BOUNDARY` rule in the LLM scanner prompt, and add sanitized fork PR webhook fixture and test suites (`pull_request.fork.opened.json`, `worker.fork-pr.test.ts`) (#2597).
