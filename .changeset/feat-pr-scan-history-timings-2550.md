---
"secureflow": minor
---

Record per-stage scan durations (`diffFetchMs`, `llmMs`, `postingMs`, `totalMs`) in `ScanResult.gateConfig.stageTimings`, extract them via `src/lib/scans/stage-timings.ts`, and display scan history with empty state and stage timings on `/dashboard/pull-requests/[id]` (`#2550`).
