---
"secureflow": minor
---

Distinguish a secret removed from code from one confirmed rotated (#2466). A resolved SECRET finding now shows "Rotation pending" until a triager confirms rotation (who, when, and a redacted note, stored on `FindingTriage` and audit logged). Detecting the same fingerprint again reopens the finding and clears the confirmation, in both the queue worker and the scan engine.
