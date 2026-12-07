---
"secureflow-cli": patch
---

fix(cli): close secret-redaction gaps in report output (#2453). `--format json` now masks source lines and suppression justifications, SARIF masks suppression justifications and fix text, and the masker also covers encrypted, PGP and truncated private keys, Stripe webhook secrets, Slack app tokens and passwords inside URLs.
