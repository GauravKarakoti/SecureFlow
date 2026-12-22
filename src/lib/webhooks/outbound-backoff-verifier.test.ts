import { describe, expect, it } from "vitest";
import { computeOutboundWebhookSignature } from "./outbound-signature";
import {
  planOutboundRetryOrDlq,
  verifyDeliveredWebhookSignature,
} from "./outbound-dispatcher";

describe("outbound-backoff-verifier", () => {
  it("distinguishes DELIVERED, retryable 429/5xx backoff, and permanent 4xx/exhausted DLQ", () => {
    expect(planOutboundRetryOrDlq({ statusCode: 204, attemptCount: 1 })).toMatchObject({
      disposition: "DELIVERED",
      retryable: false,
      delayMs: 0,
    });

    const retry429 = planOutboundRetryOrDlq({
      statusCode: 429,
      attemptCount: 2,
      maxAttempts: 5,
      retryAfterHeader: "10",
      baseDelayMs: 1_000,
      maxDelayMs: 30_000,
    });
    expect(retry429.disposition).toBe("RETRY_SCHEDULED");
    expect(retry429.retryable).toBe(true);
    expect(retry429.delayMs).toBeGreaterThanOrEqual(10_000);

    const dlq404 = planOutboundRetryOrDlq({
      statusCode: 404,
      attemptCount: 1,
      maxAttempts: 5,
    });
    expect(dlq404.disposition).toBe("PERMANENT_DLQ");
    expect(dlq404.retryable).toBe(false);

    const dlqExhausted = planOutboundRetryOrDlq({
      statusCode: 503,
      attemptCount: 5,
      maxAttempts: 5,
    });
    expect(dlqExhausted.disposition).toBe("PERMANENT_DLQ");
  });

  it("verifies X-SecureFlow-Signature HMAC headers in constant time", () => {
    const rawBody = JSON.stringify({ event: "scan.blocked", prNumber: 42 });
    const secret = "whsec-test-outbound-123";
    const sig = computeOutboundWebhookSignature(rawBody, secret);

    expect(
      verifyDeliveredWebhookSignature({
        rawBody,
        signatureHeader: sig,
        secret,
      }),
    ).toBe(true);

    expect(
      verifyDeliveredWebhookSignature({
        rawBody: `${rawBody} `,
        signatureHeader: sig,
        secret,
      }),
    ).toBe(false);
  });
});
