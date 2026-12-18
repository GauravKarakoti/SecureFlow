---
"secureflow": minor
---

Add deterministic PII and privacy detectors (`SEC_PII_PAYMENT_CARD` with Luhn validation, `SEC_PII_AADHAAR` with Verhoeff validation, and `SEC_PII_US_SSN` with SSA format checks), ignoring well-known test numbers and obvious placeholder contexts, mapping findings to the `privacy` category with configurable severity, and supporting `.secureflow.json` configuration (`rules.pii`) (#2837).
