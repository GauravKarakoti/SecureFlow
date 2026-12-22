import crypto from "node:crypto";
import { computeOutboundWebhookSignature } from "./outbound-signature";

export type OutboundDeliveryDisposition =
  | "DELIVERED"
  | "RETRY_SCHEDULED"
  | "PERMANENT_DLQ";

export interface OutboundDeliveryClassificationInput {
  statusCode?: number | null;
  networkError?: boolean;
  attemptCount: number;
  maxAttempts?: number;
  retryAfterHeader?: string | null;
  baseDelayMs?: number;
  maxDelayMs?: number;
  jitterRatio?: number;
}

export interface OutboundDeliveryClassificationResult {
  disposition: OutboundDeliveryDisposition;
  retryable: boolean;
  delayMs: number;
  reason: string;
}

/**
 * Classifies an outbound webhook delivery attempt as DELIVERED,
 * RETRY_SCHEDULED (with bounded jittered exponential backoff), or PERMANENT_DLQ.
 */
export function classifyOutboundDeliveryOutcome(
  input: OutboundDeliveryClassificationInput,
): OutboundDeliveryClassificationResult {
  const status = input.statusCode ?? null;
  const maxAttempts = Math.max(1, input.maxAttempts ?? 5);
  const attempt = Math.max(1, input.attemptCount);
  const baseDelayMs = Math.max(50, input.baseDelayMs ?? 1_000);
  const maxDelayMs = Math.max(baseDelayMs, input.maxDelayMs ?? 60_000);
  const jitterRatio = Math.min(0.5, Math.max(0, input.jitterRatio ?? 0.2));

  if (status !== null && status >= 200 && status < 300) {
    return {
      disposition: "DELIVERED",
      retryable: false,
      delayMs: 0,
      reason: `Delivered with HTTP ${status}`,
    };
  }

  const isRetryableHttp =
    status === 408 || status === 429 || (status !== null && status >= 500 && status < 600);
  const isRetryable = Boolean(input.networkError) || isRetryableHttp;

  if (!isRetryable) {
    return {
      disposition: "PERMANENT_DLQ",
      retryable: false,
      delayMs: 0,
      reason: `Non-retryable terminal HTTP status ${status ?? "unknown"}`,
    };
  }

  if (attempt >= maxAttempts) {
    return {
      disposition: "PERMANENT_DLQ",
      retryable: false,
      delayMs: 0,
      reason: `Exhausted max delivery attempts (${attempt}/${maxAttempts})`,
    };
  }

  const expDelay = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, attempt - 1));
  const jitter = Math.round(expDelay * jitterRatio);
  let delayMs = Math.min(maxDelayMs, expDelay + jitter);

  if (input.retryAfterHeader) {
    const parsedSec = Number(input.retryAfterHeader.trim());
    if (Number.isFinite(parsedSec) && parsedSec > 0) {
      delayMs = Math.min(maxDelayMs, Math.max(delayMs, Math.round(parsedSec * 1000)));
    }
  }

  return {
    disposition: "RETRY_SCHEDULED",
    retryable: true,
    delayMs,
    reason: input.networkError
      ? `Network failure; retry scheduled in ${delayMs}ms`
      : `Transient HTTP ${status}; retry scheduled in ${delayMs}ms`,
  };
}

/**
 * Verifies an `X-SecureFlow-Signature` HMAC-SHA256 header in constant time
 * for outbound webhook receiver self-tests and round-trip integrity checks.
 */
export function verifyOutboundWebhookSignature(input: {
  rawBody: string;
  signatureHeader: string | null | undefined;
  secret: string;
}): boolean {
  if (!input.signatureHeader || !input.secret) return false;
  const expected = computeOutboundWebhookSignature(input.rawBody, input.secret);
  const received = input.signatureHeader.trim();
  const bufA = Buffer.from(received, "utf8");
  const bufB = Buffer.from(expected, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}
