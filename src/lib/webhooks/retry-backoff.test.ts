import { describe, expect, it } from "vitest";
import { isRetryableWebhookStatus, parseRetryAfterMs, planWebhookRetry } from "./retry-backoff";
import { computeRedeliveryRetryPlan } from "./redeliver";

describe("Outbound Webhook Retry Backoff & Retry-After Clamping (#2321)", () => {
  it("classifies retryable vs terminal HTTP status codes", () => {
    expect(isRetryableWebhookStatus(null)).toBe(true);
    expect(isRetryableWebhookStatus(429)).toBe(true);
    expect(isRetryableWebhookStatus(408)).toBe(true);
    expect(isRetryableWebhookStatus(503)).toBe(true);

    expect(isRetryableWebhookStatus(400)).toBe(false);
    expect(isRetryableWebhookStatus(401)).toBe(false);
    expect(isRetryableWebhookStatus(404)).toBe(false);
    expect(isRetryableWebhookStatus(422)).toBe(false);
  });

  it("parses delta-seconds and HTTP-date Retry-After headers and clamps bounds", () => {
    const nowMs = Date.parse("2026-12-01T10:00:00.000Z");
    expect(parseRetryAfterMs("45", nowMs)).toBe(45_000);
    expect(parseRetryAfterMs("Tue, 01 Dec 2026 10:01:30 GMT", nowMs)).toBe(90_000);
    expect(parseRetryAfterMs("invalid-value", nowMs)).toBeNull();

    const clampedHigh = planWebhookRetry(
      { attempt: 1, statusCode: 429, retryAfterHeader: "9999" },
      { maxDelayMs: 120_000 },
    );
    expect(clampedHigh).toMatchObject({
      shouldRetry: true,
      delayMs: 120_000,
      reason: "retry_after_header",
      nextAttempt: 2,
    });
  });

  it("computes deterministic full-jitter exponential backoff and stops after maxAttempts", () => {
    const decision = planWebhookRetry(
      { attempt: 2, statusCode: 502 },
      { baseDelayMs: 2_000, minDelayMs: 1_000, maxDelayMs: 60_000, random: () => 0.5 },
    );
    // cap = 2000 * 2^2 = 8000; 0.5 * 8000 = 4000
    expect(decision).toEqual({
      shouldRetry: true,
      delayMs: 4_000,
      reason: "exponential_backoff",
      nextAttempt: 3,
    });

    const exhausted = planWebhookRetry({ attempt: 5, statusCode: 502 }, { maxAttempts: 5 });
    expect(exhausted.shouldRetry).toBe(false);
    expect(exhausted.reason).toBe("max_attempts_exhausted");

    // Integrated helper on redeliver.ts
    expect(computeRedeliveryRetryPlan(0, 404).shouldRetry).toBe(false);
  });
});
