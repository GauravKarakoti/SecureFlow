/**
 * Outbound Webhook Exponential Backoff with Full Jitter & Retry-After Clamping (#2321)
 */

export interface RetryBackoffConfig {
  minDelayMs: number;
  maxDelayMs: number;
  baseDelayMs: number;
  maxAttempts: number;
  /** Deterministic RNG returning [0, 1) for testing (default: Math.random). */
  random?: () => number;
}

export const DEFAULT_RETRY_BACKOFF_CONFIG: RetryBackoffConfig = {
  minDelayMs: 1_000,
  maxDelayMs: 300_000,
  baseDelayMs: 2_000,
  maxAttempts: 5,
};

export type RetryDecisionReason =
  "retry_after_header" | "exponential_backoff" | "terminal_status" | "max_attempts_exhausted";

export interface WebhookRetryDecision {
  shouldRetry: boolean;
  delayMs: number;
  reason: RetryDecisionReason;
  nextAttempt: number;
}

const RETRYABLE_STATUS_CODES = new Set([408, 425, 429]);
const TERMINAL_4XX_STATUS_CODES = new Set([400, 401, 403, 404, 410, 422]);

export function isRetryableWebhookStatus(statusCode?: number | null): boolean {
  if (statusCode === undefined || statusCode === null) {
    // Network / timeout error without HTTP status -> retryable
    return true;
  }
  if (statusCode >= 500 && statusCode <= 599) return true;
  if (RETRYABLE_STATUS_CODES.has(statusCode)) return true;
  if (TERMINAL_4XX_STATUS_CODES.has(statusCode)) return false;
  return statusCode < 400 ? false : false;
}

/**
 * Parse HTTP Retry-After header (delta-seconds or HTTP-date) into milliseconds.
 */
export function parseRetryAfterMs(
  retryAfterHeader: string | null | undefined,
  nowMs: number = Date.now(),
): number | null {
  if (!retryAfterHeader || !retryAfterHeader.trim()) return null;
  const trimmed = retryAfterHeader.trim();

  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isFinite(seconds) ? Math.max(0, Math.round(seconds * 1000)) : null;
  }

  const parsedDate = Date.parse(trimmed);
  if (!Number.isNaN(parsedDate)) {
    return Math.max(0, parsedDate - nowMs);
  }

  return null;
}

function clamp(val: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, val));
}

/**
 * Compute next webhook delivery retry decision with full jitter and Retry-After clamping.
 */
export function planWebhookRetry(
  input: {
    attempt: number;
    statusCode?: number | null;
    retryAfterHeader?: string | null;
    nowMs?: number;
  },
  overrides: Partial<RetryBackoffConfig> = {},
): WebhookRetryDecision {
  const config: RetryBackoffConfig = { ...DEFAULT_RETRY_BACKOFF_CONFIG, ...overrides };
  const attempt = Math.max(0, Math.floor(input.attempt));

  if (!isRetryableWebhookStatus(input.statusCode)) {
    return {
      shouldRetry: false,
      delayMs: 0,
      reason: "terminal_status",
      nextAttempt: attempt,
    };
  }

  if (attempt >= config.maxAttempts) {
    return {
      shouldRetry: false,
      delayMs: 0,
      reason: "max_attempts_exhausted",
      nextAttempt: attempt,
    };
  }

  const retryAfterMs = parseRetryAfterMs(input.retryAfterHeader, input.nowMs);
  if (retryAfterMs !== null) {
    return {
      shouldRetry: true,
      delayMs: clamp(retryAfterMs, config.minDelayMs, config.maxDelayMs),
      reason: "retry_after_header",
      nextAttempt: attempt + 1,
    };
  }

  const expCap = Math.min(config.maxDelayMs, config.baseDelayMs * Math.pow(2, attempt));
  const rand = config.random ? config.random() : Math.random();
  const jittered = Math.round(clamp(rand, 0, 0.999999) * expCap);
  const delayMs = clamp(jittered, config.minDelayMs, config.maxDelayMs);

  return {
    shouldRetry: true,
    delayMs,
    reason: "exponential_backoff",
    nextAttempt: attempt + 1,
  };
}
