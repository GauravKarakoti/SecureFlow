---
"secureflow": minor
---

Store per-scan `startedAt`, `completedAt`, `durationMs`, and nullable provider-reported `promptTokens`, `completionTokens`, and `totalTokens` on `ScanResult` with a Prisma migration, surface scan duration and token usage on Scan Details (`/dashboard/scans/[id]`) and Analytics (`/dashboard/analytics`), and display missing usage as `"Unknown"` instead of `0` (#2544).
