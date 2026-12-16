---
"secureflow": minor
---

Add deterministic mobile config security rules parsing Firebase JSON, iOS `.plist`, Android `strings.xml`, and `gradle.properties` to flag service-account credentials and signing passwords (`HIGH`) separately from public client identifiers (`INFO`) while skipping malformed files (#2849).
