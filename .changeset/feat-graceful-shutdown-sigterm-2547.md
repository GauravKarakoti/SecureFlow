---
"secureflow": minor
---

Handle `SIGTERM`/`SIGINT` in the server entrypoint (`instrumentation.ts` + `src/lib/server/shutdown.ts`): reject new webhooks and `/api/ready` with `503` (`Retry-After: 30`), wait for running scans up to configurable `SHUTDOWN_GRACE_PERIOD_MS`, and mark unfinished Check Runs (`conclusion: "failure"`) and `ScanJob` rows as failed so no scan stays stuck in-progress (#2547).
