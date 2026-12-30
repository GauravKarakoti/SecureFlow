import { describe, expect, it } from "vitest";
import {
  buildPrCoalesceLockKey,
  computeAntiStarvationPriorityWithAging,
  detectSupersededQueueBatch,
  evaluateWatchdogSweepBatch,
} from "./coalesce-aging-guard";
import { coalesceSupersededPrBatch, evaluateScanJobCoalescing } from "./job-coalescer";
import { calculateScanJobPriority, sweepStalledScanJobs } from "./priority-watchdog";

describe("superseded-PR scan coalescer & stalled-worker priority-aging watchdog", () => {
  it("normalizes PR keys and separates superseded commits from duplicate same-SHA jobs", () => {
    expect(buildPrCoalesceLockKey("  Acme/Repo ", 42.9)).toBe("acme/repo#42");
    expect(buildPrCoalesceLockKey("", 42)).toBeNull();

    const batch = detectSupersededQueueBatch([
      {
        id: "j-old",
        repositoryFullName: "Acme/App",
        prNumber: 12,
        headSha: "sha-1",
        status: "PENDING",
        queuedAtMs: 1_000,
      },
      {
        id: "j-new-dup",
        repositoryFullName: "acme/app",
        prNumber: 12,
        headSha: "sha-2",
        status: "PENDING",
        queuedAtMs: 2_000,
        seq: 1,
      },
      {
        id: "j-new",
        repositoryFullName: "acme/app",
        prNumber: 12,
        headSha: "sha-2",
        status: "PENDING",
        queuedAtMs: 3_000,
        seq: 2,
      },
    ]);

    expect(batch.retained.map((j) => j.id)).toEqual(["j-new"]);
    expect(batch.duplicateSameSha.map((j) => j.id)).toEqual(["j-new-dup"]);
    expect(batch.superseded.map((j) => j.id)).toEqual(["j-old"]);
  });

  it("computes bounded anti-starvation priority aging and sweeps stalled jobs with retry aging", () => {
    const pAged = computeAntiStarvationPriorityWithAging({
      basePriority: 8,
      queuedWaitMs: 300_000,
      attemptsMade: 1,
      maxAgingBoost: 4,
      retryPenaltyPerAttempt: 1,
    });
    expect(pAged).toBe(5);

    const sweep = evaluateWatchdogSweepBatch(
      [
        {
          id: "ok",
          status: "PROCESSING",
          startedAtMs: 90_000,
          leaseTtlMs: 30_000,
          attemptsMade: 0,
        },
        {
          id: "stalled",
          status: "PROCESSING",
          startedAtMs: 10_000,
          leaseTtlMs: 30_000,
          attemptsMade: 1,
          maxAttempts: 3,
          basePriority: 8,
        },
        {
          id: "dead",
          status: "PROCESSING",
          startedAtMs: 10_000,
          leaseTtlMs: 30_000,
          attemptsMade: 3,
          maxAttempts: 3,
        },
      ],
      100_000,
    );

    expect(sweep[0]?.verdict).toBe("HEALTHY");
    expect(sweep[1]?.verdict).toBe("REQUEUE_AGED");
    expect(sweep[1]?.nextPriority).toBe(8); // 8 - 1(90s aging) + 1(retry)
    expect(sweep[2]?.verdict).toBe("DEAD_LETTER_EXHAUSTED");
  });

  it("integrates into job-coalescer.ts and priority-watchdog.ts helpers", () => {
    const coalescePlan = coalesceSupersededPrBatch([
      {
        id: "a",
        repositoryFullName: "Org/Svc",
        prNumber: 7,
        headSha: "111",
        status: "PENDING",
        queuedAtMs: 100,
      },
      {
        id: "b",
        repositoryFullName: "org/svc",
        prNumber: 7,
        headSha: "222",
        status: "PENDING",
        queuedAtMs: 200,
      },
    ]);
    expect(coalescePlan.retained.map((j) => j.id)).toEqual(["b"]);
    expect(coalescePlan.superseded.map((j) => j.id)).toEqual(["a"]);

    const decision = evaluateScanJobCoalescing(
      { repositoryFullName: "org/svc", prNumber: 7, headSha: "333" },
      [{ id: "b", repositoryFullName: "ORG/SVC", prNumber: 7, headSha: "222", status: "PENDING" }],
    );
    expect(decision.decision).toBe("SUPERSEDE_PRIOR");

    expect(calculateScanJobPriority({ fileCount: 5, baseRef: "main", queuedWaitMs: 240_000 })).toBe(
      1,
    );

    const swept = sweepStalledScanJobs(
      [{ id: "s1", status: "PROCESSING", startedAtMs: 1000, leaseTtlMs: 5000, attemptsMade: 0 }],
      20_000,
    );
    expect(swept[0]?.verdict).toBe("REQUEUE_AGED");
  });
});
