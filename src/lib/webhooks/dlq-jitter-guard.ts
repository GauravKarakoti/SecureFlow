import { createHash } from "node:crypto";

export type HttpDlqFailureBucket =
  | "SUCCESS"
  | "PERMANENT_4XX"
  | "POISON_SIGNATURE"
  | "RATE_LIMITED_429"
  | "CIRCUIT_BROKEN"
  | "TRANSIENT_RETRYABLE";

export interface HttpStatusDlqVerdict {
  bucket: HttpDlqFailureBucket;
  retryable: boolean;
  quarantine: boolean;
  reason: string;
}

const PERMANENT_4XX_CODES = new Set([400, 401, 403, 404, 405, 410, 413, 415, 422]);
const POISON_SIGNATURE_RE =
  /malformed|invalid[_ ]payload|schema[_ ]error|bad[_ ]signature|unsupported/i;

/**
 * Classifies an HTTP webhook response code, circuit-breaker state, and failure
 * message into deterministic retryable vs poison-pill quarantine buckets.
 */
export function classifyWebhookHttpStatusForDlq(input: {
  statusCode?: number | null;
  failureReason?: string;
  circuitBroken?: boolean;
  networkError?: boolean;
}): HttpStatusDlqVerdict {
  const status = input.statusCode ?? null;

  if (status !== null && status >= 200 && status < 300) {
    return {
      bucket: "SUCCESS",
      retryable: false,
      quarantine: false,
      reason: `Delivered with HTTP ${status}.`,
    };
  }

  if (status !== null && PERMANENT_4XX_CODES.has(status)) {
    return {
      bucket: "PERMANENT_4XX",
      retryable: false,
      quarantine: true,
      reason: `Permanent HTTP ${status} response; quarantining to prevent infinite replay.`,
    };
  }

  if (input.failureReason && POISON_SIGNATURE_RE.test(input.failureReason)) {
    return {
      bucket: "POISON_SIGNATURE",
      retryable: false,
      quarantine: true,
      reason: `Non-transient failure signature: "${input.failureReason}".`,
    };
  }

  if (status === 429) {
    return {
      bucket: "RATE_LIMITED_429",
      retryable: true,
      quarantine: false,
      reason: "Receiver rate-limited (HTTP 429); schedule replay with backoff.",
    };
  }

  if (input.circuitBroken) {
    return {
      bucket: "CIRCUIT_BROKEN",
      retryable: true,
      quarantine: false,
      reason: "Circuit breaker was open; schedule replay with backoff.",
    };
  }

  const isTransient =
    Boolean(input.networkError) ||
    status === null ||
    status === 408 ||
    (status >= 500 && status < 600);

  if (!isTransient) {
    return {
      bucket: "PERMANENT_4XX",
      retryable: false,
      quarantine: true,
      reason: `Non-retryable terminal HTTP status ${status}.`,
    };
  }

  return {
    bucket: "TRANSIENT_RETRYABLE",
    retryable: true,
    quarantine: false,
    reason: input.networkError
      ? "Transient network failure; eligible for replay."
      : `Transient delivery failure (status ${status ?? "network_error"}); eligible for replay.`,
  };
}

/**
 * Computes a deterministic jitter ratio in `[0, 1]` from a delivery ID and attempt number
 * to spread retry storms evenly without non-deterministic randomness.
 */
function deterministicJitterFactor(seedKey: string, attemptCount: number): number {
  const digest = createHash("sha256")
    .update(`${seedKey}:${attemptCount}`, "utf8")
    .digest();
  const sample = digest.readUInt32BE(0);
  return sample / 0xffffffff;
}

/**
 * Computes a bounded exponential backoff delay with optional deterministic jitter
 * and numeric/HTTP-date `Retry-After` honoring.
 */
export function computeDeterministicJitteredBackoffDelay(input: {
  attemptCount: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  jitterRatio?: number;
  seedKey?: string;
  retryAfterHeader?: string | null;
  nowMs?: number;
}): number {
  const attempt = Math.max(1, Math.floor(input.attemptCount));
  const baseDelayMs = Math.max(50, input.baseDelayMs ?? 1_000);
  const maxDelayMs = Math.max(baseDelayMs, input.maxDelayMs ?? 60_000);
  const jitterRatio = Math.min(0.5, Math.max(0, input.jitterRatio ?? 0.2));

  const expDelay = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, attempt - 1));
  const jitterUnit = input.seedKey ? deterministicJitterFactor(input.seedKey, attempt) : 1;
  const jitterMs = Math.round(expDelay * jitterRatio * jitterUnit);
  let delayMs = Math.min(maxDelayMs, expDelay + jitterMs);

  if (input.retryAfterHeader) {
    const trimmed = input.retryAfterHeader.trim();
    const parsedSec = Number(trimmed);
    if (trimmed !== "" && Number.isFinite(parsedSec) && parsedSec > 0) {
      delayMs = Math.min(maxDelayMs, Math.max(delayMs, Math.round(parsedSec * 1000)));
    } else if (trimmed !== "") {
      const dateMs = Date.parse(trimmed);
      const nowMs = input.nowMs ?? Date.now();
      if (Number.isFinite(dateMs) && dateMs > nowMs) {
        delayMs = Math.min(maxDelayMs, Math.max(delayMs, Math.round(dateMs - nowMs)));
      }
    }
  }

  return delayMs;
}

export interface BackoffScheduleVerificationResult {
  valid: boolean;
  scheduleMs: number[];
  totalCumulativeDelayMs: number;
  violations: string[];
}

/**
 * Verifies a sequence of retry delays against minimum/maximum bounds, numeric
 * finiteness, and monotonic non-decreasing growth invariants.
 */
export function verifyBackoffScheduleInvariants(
  scheduleMs: readonly number[],
  options: {
    minDelayMs?: number;
    maxDelayMs?: number;
    requireNonDecreasing?: boolean;
  } = {},
): BackoffScheduleVerificationResult {
  const minDelayMs = Math.max(0, options.minDelayMs ?? 50);
  const maxDelayMs = Math.max(minDelayMs, options.maxDelayMs ?? 300_000);
  const requireNonDecreasing = options.requireNonDecreasing ?? false;
  const violations: string[] = [];
  let totalCumulativeDelayMs = 0;

  for (let i = 0; i < scheduleMs.length; i++) {
    const delay = scheduleMs[i]!;
    if (typeof delay !== "number" || !Number.isFinite(delay) || delay < 0) {
      violations.push(`Attempt ${i + 1}: delay "${delay}" is not a finite non-negative number.`);
      continue;
    }
    if (delay < minDelayMs) {
      violations.push(`Attempt ${i + 1}: delay ${delay}ms is below minDelayMs (${minDelayMs}ms).`);
    }
    if (delay > maxDelayMs) {
      violations.push(`Attempt ${i + 1}: delay ${delay}ms exceeds maxDelayMs (${maxDelayMs}ms).`);
    }
    if (requireNonDecreasing && i > 0 && delay < scheduleMs[i - 1]!) {
      violations.push(
        `Attempt ${i + 1}: delay ${delay}ms decreased below previous attempt ${scheduleMs[i - 1]}ms.`,
      );
    }
    totalCumulativeDelayMs += delay;
  }

  return {
    valid: violations.length === 0,
    scheduleMs: [...scheduleMs],
    totalCumulativeDelayMs,
    violations,
  };
}
