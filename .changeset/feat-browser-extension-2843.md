---
"secureflow": minor
---

Add Chrome and Firefox Manifest V3 browser extension (`packages/browser-extension`) showing SecureFlow PR scan verdicts, severity counts, top 3 findings, and a Mission Control link on connected GitHub pull requests via a scoped `scans:read` API endpoint (`/api/extension/pr-summary`), plus Chrome Web Store and Firefox AMO publish documentation (`docs/browser-extension.md`) (#2843).
