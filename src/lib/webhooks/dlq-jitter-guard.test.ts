import { describe, expect, it } from "vitest";
import {
  classifyWebhookHttpStatusForDlq,
  computeDeterministicJitteredBackoffDelay,
  verifyBackoffScheduleInvariants,
} from "./dlq-jitter-guard";
import { classifyDlqEntry, planDlqReplaySchedule } from "./dlq-classifier";
import {
  classifyOutboundDeliveryOutcome,
  verifyOutboundBackoffSchedule,
} from "./outbound-backoff-verifier";

describe("HTTP-status DLQ failure classifier & jittered exponential-backoff schedule verifier", () => {
  it("partitions 4xx permanent failures, poison error messages, 429 limits, and 5xx transient failures", () => {
    expect(classifyWebhookHttpStatusForDlq({ statusCode: 404 }).bucket).toBe("PERMANENT_4XX");
    expect(classifyWebhookHttpStatusForDlq({ statusCode: 413 }).quarantine).toBe(true);
    expect(
      classifyWebhookHttpStatusForDlq({ statusCode: 500, failureReason: "bad_signature" }).bucket,
    ).toBe("POISON_SIGNATURE");
    expect(classifyWebhookHttpStatusForDlq({ statusCode: 429 }).bucket).toBe("RATE_LIMITED_429");
    expect(classifyWebhookHttpStatusForDlq({ statusCode: 503 }).retryable).toBe(true);
  });

  it("computes deterministic seeded jitter delays and validates backoff schedule invariants", () => {
    const d1 = computeDeterministicJitteredBackoffDelay({
      attemptCount: 2,
      baseDelayMs: 1_000,
      maxDelayMs: 30_000,
      jitterRatio: 0.25,
      seedKey: "delivery-abc",
    });
    const d1Repeat = computeDeterministicJitteredBackoffDelay({
      attemptCount: 2,
      baseDelayMs: 1_000,
      maxDelayMs: 30_000,
      jitterRatio: 0.25,
      seedKey: "delivery-abc",
    });
    expect(d1).toBe(d1Repeat);
    expect(d1).toBeGreaterThanOrEqual(2_000);
    expect(d1).toBeLessThanOrEqual(2_500);

    const badSchedule = verifyBackoffScheduleInvariants([1_000, 500, 999_999], {
      minDelayMs: 1_000,
      maxDelayMs: 60_000,
      requireNonDecreasing: true,
    });
    expect(badSchedule.valid).toBe(false);
    expect(badSchedule.violations.length).toBeGreaterThanOrEqual(3);
  });

  it("integrates into dlq-classifier and outbound-backoff-verifier schedule planning", () => {
    const dlq429 = classifyDlqEntry(
      {
        id: "dlq-1",
        statusCode: 429,
        attempts: 2,
        failureReason: "Too Many Requests",
        circuitBroken: false,
      },
      { jitterRatio: 0.2, seedKey: "dlq-1" },
    );
    expect(dlq429.classification).toBe("RATE_LIMITED_BACKOFF");
    expect(dlq429.recommendedDelayMs).toBeGreaterThanOrEqual(30_000);

    const scheduleCheck = planDlqReplaySchedule(
      {
        id: "dlq-2",
        statusCode: 503,
        attempts: 1,
        failureReason: "Service Unavailable",
        circuitBroken: false,
      },
      { maxReplayAttempts: 4, jitterRatio: 0.1 },
    );
    expect(scheduleCheck.verification.valid).toBe(true);
    expect(scheduleCheck.scheduleMs).toHaveLength(3);

    const outbound = classifyOutboundDeliveryOutcome({
      statusCode: 413,
      attemptCount: 1,
      maxAttempts: 5,
    });
    expect(outbound.disposition).toBe("PERMANENT_DLQ");

    const outboundCheck = verifyOutboundBackoffSchedule({
      statusCode: 503,
      maxAttempts: 4,
      baseDelayMs: 1_000,
      maxDelayMs: 30_000,
      jitterRatio: 0.2,
      seedKey: "wh-endpoint-1",
    });
    expect(outboundCheck.valid).toBe(true);
    expect(outboundCheck.scheduleMs).toHaveLength(3);
  });
});
