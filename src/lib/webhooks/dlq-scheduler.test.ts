import { describe, expect, it } from "vitest";
import { computeDlqBackoffDelayMs, scheduleDlqRedelivery } from "./dlq-scheduler";

describe("dlq-scheduler (#2629)", () => {
  it("computes capped exponential backoff with deterministic seeded jitter", () => {
    const a = computeDlqBackoffDelayMs(3, {
      baseDelayMs: 1000,
      maxDelayMs: 60_000,
      seedKey: "dlq-1",
    });
    const b = computeDlqBackoffDelayMs(3, {
      baseDelayMs: 1000,
      maxDelayMs: 60_000,
      seedKey: "dlq-1",
    });
    expect(a).toBe(b);
    expect(a).toBeGreaterThanOrEqual(3000);
    expect(a).toBeLessThanOrEqual(5000);

    const capped = computeDlqBackoffDelayMs(10, {
      baseDelayMs: 1000,
      maxDelayMs: 10_000,
      seedKey: "dlq-1",
    });
    expect(capped).toBeLessThanOrEqual(10_000);
  });

  it("quarantines 4xx poison payloads, trips endpoint circuits, and schedules 5xx retries", () => {
    const poison = scheduleDlqRedelivery({
      id: "dlq-p",
      webhookId: "wh-1",
      attempts: 1,
      statusCode: 422,
      circuitBroken: false,
    });
    expect(poison.action).toBe("QUARANTINE_POISON");
    expect(poison.remainingRetries).toBe(0);

    const tripped = scheduleDlqRedelivery(
      {
        id: "dlq-c",
        webhookId: "wh-1",
        attempts: 2,
        statusCode: 503,
        circuitBroken: false,
      },
      { consecutiveEndpointFailures: 5, circuitTripThreshold: 5 },
    );
    expect(tripped.action).toBe("TRIP_ENDPOINT_CIRCUIT");

    const retry = scheduleDlqRedelivery(
      {
        id: "dlq-r",
        webhookId: "wh-1",
        attempts: 1,
        statusCode: 502,
        circuitBroken: false,
      },
      { baseDelayMs: 1000, nowMs: 1_700_000_000_000 },
    );
    expect(retry.action).toBe("SCHEDULE_RETRY");
    expect(retry.delayMs).toBeGreaterThanOrEqual(1000);
    expect(retry.nextRetryAtIso).not.toBeNull();
  });
});
