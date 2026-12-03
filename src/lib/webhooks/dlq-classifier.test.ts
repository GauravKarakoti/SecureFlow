import { beforeEach, describe, expect, it } from "vitest";
import { classifyDlqEntry } from "./dlq-classifier";
import { clearDlqStore, enqueueToDlq, evaluateDlqReplayEligibility } from "./dlq";

describe("DLQ Replay Classifier & Poison-Pill Quarantine (#2378)", () => {
  beforeEach(() => {
    clearDlqStore();
  });

  it("classifies transient, rate-limited, and poison-pill DLQ entries deterministically", () => {
    expect(
      classifyDlqEntry({
        id: "d1",
        statusCode: 503,
        attempts: 2,
        failureReason: "Upstream 503 Service Unavailable",
        circuitBroken: false,
      }),
    ).toMatchObject({
      classification: "TRANSIENT_REPLAYABLE",
      eligibleForReplay: true,
    });

    expect(
      classifyDlqEntry({
        id: "d2",
        statusCode: 429,
        attempts: 1,
        failureReason: "Too Many Requests",
        circuitBroken: false,
      }),
    ).toMatchObject({
      classification: "RATE_LIMITED_BACKOFF",
      eligibleForReplay: true,
      recommendedDelayMs: 15_000,
    });

    expect(
      classifyDlqEntry({
        id: "d3",
        statusCode: 400,
        attempts: 1,
        failureReason: "Bad Request",
        circuitBroken: false,
      }).classification,
    ).toBe("POISON_PILL_QUARANTINE");

    expect(
      classifyDlqEntry(
        {
          id: "d4",
          statusCode: 500,
          attempts: 5,
          failureReason: "Internal Server Error",
          circuitBroken: false,
        },
        { maxReplayAttempts: 5 },
      ).eligibleForReplay,
    ).toBe(false);
  });

  it("integrates with dlq.ts store via evaluateDlqReplayEligibility", () => {
    enqueueToDlq({
      webhookId: "wh-1",
      url: "https://example.com/hook",
      secret: "secret-1234567890",
      event: "scan.completed",
      envelope: {
        id: "evt-1",
        event: "scan.completed",
        timestamp: "2026-12-02T00:00:00.000Z",
        data: {},
      } as any,
      failureReason: "Timeout",
      statusCode: 504,
      attempts: 1,
    });

    enqueueToDlq({
      webhookId: "wh-1",
      url: "https://example.com/hook",
      secret: "secret-1234567890",
      event: "scan.completed",
      envelope: {
        id: "evt-2",
        event: "scan.completed",
        timestamp: "2026-12-02T00:00:00.000Z",
        data: {},
      } as any,
      failureReason: "malformed_payload",
      statusCode: 422,
      attempts: 1,
    });

    const summary = evaluateDlqReplayEligibility(5);
    expect(summary.replayable).toHaveLength(1);
    expect(summary.quarantined).toHaveLength(1);
    expect(summary.decisions).toHaveLength(2);
  });
});
