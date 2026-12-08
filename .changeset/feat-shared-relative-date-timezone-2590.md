---
"secureflow": minor
---

Add per-user `preferredTimezone` setting (defaulting to browser timezone), propagate it via `TimezoneProvider` to the shared `<TimeAgo />` component with explicit timezone tooltips and keyboard focus support, and unify remaining scan/delivery timestamps onto `<TimeAgo />` (#2590).
