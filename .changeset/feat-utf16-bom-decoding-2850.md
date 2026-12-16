---
"secureflow": minor
---

Detect UTF-8 with BOM and UTF-16LE/BE files (via BOM and null-byte heuristics), decode them cleanly with exact line numbers before scanning, and continue skipping true binary files (#2850).
