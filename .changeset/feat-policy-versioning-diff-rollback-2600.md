---
"secureflow": minor
---

Harden policy versioning, two-version text & metadata diffs, and non-destructive rollback with Vault Logs: snapshot pre-edit state when unversioned templates are edited, always tag restored versions as `RESTORE`, fix `PolicyHistoryModal` auto-loading on open and two-version comparison selectors, improve `computeTextDiff` with LCS line alignment, and expand edit/diff/rollback tests (#2600).
