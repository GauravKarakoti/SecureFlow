import crypto from "node:crypto";
import { computeOutboundWebhookSignature } from "./outbound-signature";
import {
  classifyWebhookHttpStatusForDlq,
  computeDeterministicJitteredBackoffDelay,
  verifyBackoffScheduleInvariants,
  type BackoffScheduleVerificationResult,
} from "./dlq-jitter-guard";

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
  seedKey?: string;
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

  const verdict = classifyWebhookHttpStatusForDlq({
    statusCode: status,
    networkError: input.networkError,
  });

  if (verdict.bucket === "SUCCESS") {
    return {
      disposition: "DELIVERED",
      retryable: false,
      delayMs: 0,
      reason: `Delivered with HTTP ${status}`,
    };
  }

  if (!verdict.retryable) {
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

  const delayMs = computeDeterministicJitteredBackoffDelay({
    attemptCount: attempt,
    baseDelayMs,
    maxDelayMs,
    jitterRatio,
    seedKey: input.seedKey,
    retryAfterHeader: input.retryAfterHeader,
  });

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

/**
 * Generates and validates an outbound webhook retry schedule across `1..(maxAttempts - 1)`
 * against min/max delay bounds.
 */
export function verifyOutboundBackoffSchedule(
  input: Omit<OutboundDeliveryClassificationInput, "attemptCount">,
): BackoffScheduleVerificationResult {
  const maxAttempts = Math.max(1, input.maxAttempts ?? 5);
  const baseDelayMs = Math.max(50, input.baseDelayMs ?? 1_000);
  const maxDelayMs = Math.max(baseDelayMs, input.maxDelayMs ?? 60_000);
  const scheduleMs: number[] = [];

  for (let attempt = 1; attempt < maxAttempts; attempt++) {
    const res = classifyOutboundDeliveryOutcome({
      ...input,
      attemptCount: attempt,
    });
    if (!res.retryable) break;
    scheduleMs.push(res.delayMs);
  }

  return verifyBackoffScheduleInvariants(scheduleMs, {
    minDelayMs: baseDelayMs,
    maxDelayMs,
  });
}
