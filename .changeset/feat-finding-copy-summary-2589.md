---
"secureflow": minor
---

Add an accessible Copy Summary button on finding cards (`CopyFindingSummaryButton`) with screen-reader `role="status"` announcements, opt-in code snippet inclusion (excluded by default), and a `document.execCommand("copy")` fallback when the Clipboard API is unavailable (#2589).
