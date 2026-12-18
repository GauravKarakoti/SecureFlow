import { describe, it, expect, beforeEach } from "vitest";
import {
  extractRetryAfterMs,
  RateLimitAbortError,
  SharedLlmRateLimitBudget,
} from "./llm-rate-limit";

describe("SharedLlmRateLimitBudget (#2735)", () => {
  beforeEach(() => {
    // Nothing global needed; tests construct isolated clocks/budgets.
  });

  it("extracts retry-after-ms, retry-after seconds, and bounded exponential backoff", () => {
    expect(extractRetryAfterMs({ "retry-after-ms": "250" }, 1)).toBe(250);
    expect(extractRetryAfterMs(new Headers({ "retry-after": "0.1" }), 1)).toBe(100);
    expect(
      extractRetryAfterMs(new Headers({ "retry-after": "45" }), 1, { maxWaitMs: 15_000 }),
    ).toBe(15_000);
    expect(extractRetryAfterMs(undefined, 1, { baseBackoffMs: 500 })).toBe(500);
    expect(extractRetryAfterMs(undefined, 3, { baseBackoffMs: 500 })).toBe(2_000);
  });

  it("coalesces simultaneous rate-limit pauses and staggers subsequent turns across callers", async () => {
    const budget = new SharedLlmRateLimitBudget({ initialSpacingMs: 40, maxSpacingMs: 200 });
    budget.recordRateLimit(50);

    const completionTimes: number[] = [];
    const startedAt = Date.now();

    await Promise.all([
      budget.waitForTurn().then(() => completionTimes.push(Date.now() - startedAt)),
      budget.waitForTurn().then(() => completionTimes.push(Date.now() - startedAt)),
      budget.waitForTurn().then(() => completionTimes.push(Date.now() - startedAt)),
    ]);

    completionTimes.sort((a, b) => a - b);
    // All callers respected the initial ~50ms pause and staggered rather than bursting together.
    expect(completionTimes[0]).toBeGreaterThanOrEqual(40);
    expect(completionTimes[2] - completionTimes[0]).toBeGreaterThanOrEqual(65);
    expect(budget.getSnapshot().rateLimitHits).toBe(1);
    expect(budget.getSnapshot().minSpacingMs).toBe(40);
  });

  it("relaxes adaptive spacing smoothly as successes accumulate", () => {
    const budget = new SharedLlmRateLimitBudget({ initialSpacingMs: 200, maxSpacingMs: 1000 });
    budget.recordRateLimit(100);
    expect(budget.getSnapshot().minSpacingMs).toBe(200);

    budget.recordSuccess();
    expect(budget.getSnapshot().minSpacingMs).toBe(100);

    budget.recordSuccess();
    expect(budget.getSnapshot().minSpacingMs).toBe(50);

    budget.recordSuccess();
    expect(budget.getSnapshot().minSpacingMs).toBe(0);
  });

  it("returns false immediately if cooldown extends past caller deadlineAt", async () => {
    let clock = 1_000;
    const budget = new SharedLlmRateLimitBudget({
      initialSpacingMs: 100,
      now: () => clock,
    });

    budget.recordRateLimit(5_000); // pausedUntil = 6_000
    const allowed = await budget.waitForTurn({ deadlineAt: 2_500 });
    expect(allowed).toBe(false);

    clock = 6_100;
    const allowedLater = await budget.waitForTurn({ deadlineAt: 10_000 });
    expect(allowedLater).toBe(true);
  });

  it("aborts pending wait when AbortSignal fires", async () => {
    const budget = new SharedLlmRateLimitBudget();
    budget.recordRateLimit(2_000);

    const controller = new AbortController();
    const waitPromise = budget.waitForTurn({ signal: controller.signal });
    setTimeout(() => controller.abort(new RateLimitAbortError("fatal stop")), 15);

    await expect(waitPromise).rejects.toThrow("fatal stop");
  });
});
