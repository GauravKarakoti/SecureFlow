import { describe, expect, it } from "vitest";
import {
  calculateScanJobPriority,
  computeWatchdogBackoffMs,
  evaluateStalledScanJob,
} from "./priority-watchdog";

describe("queue priority-watchdog (#2785)", () => {
  it("prioritizes small hotfix/main PRs over massive refactor PRs and applies aging", () => {
    const hotfix = calculateScanJobPriority({
      fileCount: 3,
      baseRef: "main",
      queuedWaitMs: 0,
    });
    const massive = calculateScanJobPriority({
      fileCount: 250,
      baseRef: "feature/big-refactor",
      queuedWaitMs: 0,
    });
    expect(hotfix).toBe(1);
    expect(massive).toBe(11);
    expect(hotfix).toBeLessThan(massive);

    const aged = calculateScanJobPriority({
      fileCount: 250,
      baseRef: "feature/big-refactor",
      queuedWaitMs: 300_000,
    });
    expect(aged).toBeLessThan(massive);
  });

  it("recovers stalled PROCESSING jobs with bounded backoff or dead-letters at maxAttempts", () => {
    const nowMs = 1_000_000;
    expect(
      evaluateStalledScanJob({
        status: "PROCESSING",
        startedAtMs: nowMs - 30_000,
        nowMs,
        leaseTtlMs: 120_000,
        attemptsMade: 1,
      }).action,
    ).toBe("NOOP");

    const retry = evaluateStalledScanJob({
      status: "PROCESSING",
      startedAtMs: nowMs - 150_000,
      nowMs,
      leaseTtlMs: 120_000,
      attemptsMade: 1,
      maxAttempts: 3,
    });
    expect(retry).toMatchObject({
      action: "RETRY",
      nextStatus: "PENDING",
      delayMs: 4_000,
    });

    const dlq = evaluateStalledScanJob({
      status: "PROCESSING",
      startedAtMs: nowMs - 150_000,
      nowMs,
      leaseTtlMs: 120_000,
      attemptsMade: 3,
      maxAttempts: 3,
    });
    expect(dlq).toMatchObject({
      action: "DEAD_LETTER",
      nextStatus: "FAILED",
    });

    expect(computeWatchdogBackoffMs(10, 2_000, 60_000)).toBe(60_000);
  });
});
