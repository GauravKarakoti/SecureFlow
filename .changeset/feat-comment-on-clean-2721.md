---
"secureflow": minor
"secureflow-cli": minor
---

Add the `commentOnClean` repository/config setting (default `true`). When set to `false` via `.secureflow.json` or Dashboard Settings, clean scans with zero findings only update the Check Run without creating a new PR comment, while updating any earlier findings comment in place to reflect the clean result (#2721).
