/**
 * Shared LLM Rate-Limit Budget Coordinator (#2735).
 *
 * Coordinates backoff cooldowns and adaptive inter-request pacing across all
 * concurrent chunks in a scan AND across concurrent scan jobs in the worker
 * process so HTTP 429 responses slow down the entire pool cleanly instead of
 * triggering a retry thundering herd or failing healthy chunks.
 */

export interface RateLimitBudgetOptions {
  /** Initial inter-request spacing applied across callers after a 429 (ms). */
  initialSpacingMs?: number;
  /** Maximum adaptive inter-request spacing across callers (ms). */
  maxSpacingMs?: number;
  /** Default cap for a single 429 wait interval (ms). */
  maxWaitMs?: number;
  /** Optional clock override for deterministic unit tests. */
  now?: () => number;
}

export interface WaitForTurnOptions {
  signal?: AbortSignal;
  deadlineAt?: number;
}

export interface RateLimitBudgetSnapshot {
  pausedUntil: number;
  minSpacingMs: number;
  rateLimitHits: number;
}

export class RateLimitAbortError extends Error {
  constructor(message = "Aborted while waiting for shared LLM rate-limit budget") {
    super(message);
    this.name = "RateLimitAbortError";
  }
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) {
    if (signal?.aborted) {
      return Promise.reject(
        signal.reason instanceof Error ? signal.reason : new RateLimitAbortError(),
      );
    }
    return Promise.resolve();
  }

  return new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason instanceof Error ? signal.reason : new RateLimitAbortError());
      return;
    }

    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason instanceof Error ? signal.reason : new RateLimitAbortError());
    };

    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);

    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

type HeaderSource =
  Record<string, unknown> | { get?: (name: string) => string | null } | undefined | null;

function readHeaderValue(headers: HeaderSource, name: string): string | undefined {
  if (!headers || typeof headers !== "object") return undefined;
  if (typeof (headers as { get?: unknown }).get === "function") {
    const val = (headers as { get: (k: string) => string | null }).get(name);
    return typeof val === "string" ? val : undefined;
  }
  const record = headers as Record<string, unknown>;
  const direct = record[name] ?? record[name.toLowerCase()];
  if (typeof direct === "string") return direct;
  if (typeof direct === "number" && Number.isFinite(direct)) return String(direct);
  return undefined;
}

/**
 * Extracts a retry delay (ms) from rate-limit response headers or falls back to
 * bounded exponential backoff.
 */
export function extractRetryAfterMs(
  headers: HeaderSource,
  attempt: number,
  options?: { baseBackoffMs?: number; maxWaitMs?: number },
): number {
  const baseBackoffMs = options?.baseBackoffMs ?? 1_000;
  const maxWaitMs = options?.maxWaitMs ?? 15_000;

  const retryAfterMsRaw = readHeaderValue(headers, "retry-after-ms");
  if (retryAfterMsRaw !== undefined) {
    const parsedMs = Number(retryAfterMsRaw.trim());
    if (Number.isFinite(parsedMs) && parsedMs >= 0) {
      return Math.min(maxWaitMs, Math.max(0, parsedMs));
    }
  }

  const retryAfterRaw = readHeaderValue(headers, "retry-after");
  if (retryAfterRaw !== undefined) {
    const trimmed = retryAfterRaw.trim();
    const numericSeconds = Number(trimmed);
    if (Number.isFinite(numericSeconds) && numericSeconds >= 0) {
      return Math.min(maxWaitMs, Math.max(0, Math.round(numericSeconds * 1_000)));
    }
    const parsedDate = Date.parse(trimmed);
    if (Number.isFinite(parsedDate)) {
      return Math.min(maxWaitMs, Math.max(0, parsedDate - Date.now()));
    }
  }

  const exp = baseBackoffMs * Math.pow(2, Math.max(0, attempt - 1));
  return Math.min(maxWaitMs, Math.max(0, Math.round(exp)));
}

export class SharedLlmRateLimitBudget {
  private readonly initialSpacingMs: number;
  private readonly maxSpacingMs: number;
  private readonly maxWaitMs: number;
  private readonly now: () => number;

  private pausedUntil = 0;
  private minSpacingMs = 0;
  private nextSlotAt = 0;
  private rateLimitHits = 0;

  constructor(options?: RateLimitBudgetOptions) {
    this.initialSpacingMs = Math.max(0, options?.initialSpacingMs ?? 150);
    this.maxSpacingMs = Math.max(this.initialSpacingMs, options?.maxSpacingMs ?? 5_000);
    this.maxWaitMs = Math.max(0, options?.maxWaitMs ?? 15_000);
    this.now = options?.now ?? (() => Date.now());
  }

  /**
   * Records a 429 / rate-limit signal: extends the shared cooldown window and
   * increases inter-request pacing across all callers sharing this budget.
   */
  recordRateLimit(waitMs: number): void {
    const currentNow = this.now();
    const clampedWait = Math.min(this.maxWaitMs, Math.max(0, waitMs));
    this.rateLimitHits += 1;

    if (clampedWait > 0) {
      this.pausedUntil = Math.max(this.pausedUntil, currentNow + clampedWait);
      this.nextSlotAt = Math.max(this.nextSlotAt, this.pausedUntil);
    }

    if (this.initialSpacingMs > 0) {
      this.minSpacingMs =
        this.minSpacingMs <= 0
          ? this.initialSpacingMs
          : Math.min(this.maxSpacingMs, this.minSpacingMs * 2);
    }
  }

  /**
   * Relaxes adaptive spacing after a successful LLM completion.
   */
  recordSuccess(): void {
    if (this.minSpacingMs <= 0) return;
    const halved = Math.floor(this.minSpacingMs / 2);
    this.minSpacingMs = halved < 50 ? 0 : halved;
  }

  /**
   * Waits for both any active shared cooldown and a staggered dispatch slot.
   * Returns `false` if waiting would exceed `deadlineAt`.
   */
  async waitForTurn(options?: WaitForTurnOptions): Promise<boolean> {
    const signal = options?.signal;
    const deadlineAt = options?.deadlineAt;

    for (;;) {
      if (signal?.aborted) {
        throw signal.reason instanceof Error ? signal.reason : new RateLimitAbortError();
      }

      const currentNow = this.now();
      if (deadlineAt !== undefined && currentNow >= deadlineAt) {
        return false;
      }

      // First wait until any active shared cooldown window elapses.
      if (currentNow < this.pausedUntil) {
        const waitTarget = this.pausedUntil;
        if (deadlineAt !== undefined && waitTarget > deadlineAt) {
          return false;
        }
        await sleepWithAbort(waitTarget - currentNow, signal);
        continue;
      }

      // Apply staggered pacing if rate-limit backoff spacing is active.
      if (this.minSpacingMs > 0) {
        const scheduledAt = Math.max(currentNow, this.nextSlotAt, this.pausedUntil);
        if (deadlineAt !== undefined && scheduledAt > deadlineAt) {
          return false;
        }
        this.nextSlotAt = scheduledAt + this.minSpacingMs;
        if (scheduledAt > currentNow) {
          await sleepWithAbort(scheduledAt - currentNow, signal);
          if (this.now() < this.pausedUntil) {
            continue;
          }
        }
      }

      return true;
    }
  }

  getSnapshot(): RateLimitBudgetSnapshot {
    return {
      pausedUntil: this.pausedUntil,
      minSpacingMs: this.minSpacingMs,
      rateLimitHits: this.rateLimitHits,
    };
  }

  reset(): void {
    this.pausedUntil = 0;
    this.minSpacingMs = 0;
    this.nextSlotAt = 0;
    this.rateLimitHits = 0;
  }
}

export const sharedLlmRateLimitBudget = new SharedLlmRateLimitBudget();

export function resetSharedLlmRateLimitBudget(): void {
  sharedLlmRateLimitBudget.reset();
}
