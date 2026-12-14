---
"secureflow": minor
---

Ensure diff-plus-enabled-policy scan caching records `reusedFromCache` on `ScanResult` records, displays a `Cached result` indicator on scan detail and PR scan history views, surfaces cache reuse notices in GitHub Check Runs, ignores disabled-policy edits in cache keys, and skips full-diff cache writes on timed-out partial scans (#2731).
