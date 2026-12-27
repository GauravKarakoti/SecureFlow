export type IntegrationProvider = "slack" | "teams" | "telegram" | "discord";
export type CircuitState = "CLOSED" | "OPEN" | "HALF_OPEN";

export interface CircuitAttemptDecision {
  allowed: boolean;
  state: CircuitState;
  retryAfterMs: number;
}

export interface ProviderPayloadValidationResult {
  valid: boolean;
  errors: string[];
}

interface ProviderCircuitRecord {
  state: CircuitState;
  consecutiveFailures: number;
  openedAtMs: number;
  halfOpenProbeInFlight: boolean;
}

const SLACK_MAX_BYTES = 32_768;
const TEAMS_MAX_BYTES = 28_672;
const TELEGRAM_MAX_TEXT_LENGTH = 4_096;

/**
 * Per-provider circuit breaker transitioning CLOSED -> OPEN -> HALF_OPEN
 * based on consecutive downstream failures and cooldown windows.
 */
export class ProviderCircuitBreaker {
  private readonly records = new Map<string, ProviderCircuitRecord>();
  private readonly failureThreshold: number;
  private readonly cooldownMs: number;

  constructor(options: { failureThreshold?: number; cooldownMs?: number } = {}) {
    this.failureThreshold = Math.max(1, options.failureThreshold ?? 3);
    this.cooldownMs = Math.max(100, options.cooldownMs ?? 30_000);
  }

  private getOrCreate(provider: string): ProviderCircuitRecord {
    let rec = this.records.get(provider);
    if (!rec) {
      rec = {
        state: "CLOSED",
        consecutiveFailures: 0,
        openedAtMs: 0,
        halfOpenProbeInFlight: false,
      };
      this.records.set(provider, rec);
    }
    return rec;
  }

  canAttempt(provider: IntegrationProvider | string, nowMs = Date.now()): CircuitAttemptDecision {
    const rec = this.getOrCreate(provider.toLowerCase());

    if (rec.state === "CLOSED") {
      return { allowed: true, state: "CLOSED", retryAfterMs: 0 };
    }

    const elapsed = nowMs - rec.openedAtMs;
    if (elapsed < this.cooldownMs) {
      return {
        allowed: false,
        state: "OPEN",
        retryAfterMs: Math.max(0, this.cooldownMs - elapsed),
      };
    }

    if (!rec.halfOpenProbeInFlight) {
      rec.state = "HALF_OPEN";
      rec.halfOpenProbeInFlight = true;
      return { allowed: true, state: "HALF_OPEN", retryAfterMs: 0 };
    }

    return { allowed: false, state: "HALF_OPEN", retryAfterMs: this.cooldownMs };
  }

  recordSuccess(provider: IntegrationProvider | string): void {
    const rec = this.getOrCreate(provider.toLowerCase());
    rec.state = "CLOSED";
    rec.consecutiveFailures = 0;
    rec.openedAtMs = 0;
    rec.halfOpenProbeInFlight = false;
  }

  recordFailure(provider: IntegrationProvider | string, nowMs = Date.now()): CircuitState {
    const rec = this.getOrCreate(provider.toLowerCase());
    if (rec.state === "HALF_OPEN") {
      rec.state = "OPEN";
      rec.openedAtMs = nowMs;
      rec.halfOpenProbeInFlight = false;
      return rec.state;
    }

    rec.consecutiveFailures += 1;
    if (rec.consecutiveFailures >= this.failureThreshold) {
      rec.state = "OPEN";
      rec.openedAtMs = nowMs;
      rec.halfOpenProbeInFlight = false;
    }
    return rec.state;
  }

  reset(provider?: IntegrationProvider | string): void {
    if (provider) {
      this.records.delete(provider.toLowerCase());
    } else {
      this.records.clear();
    }
  }
}

export const defaultProviderCircuitBreaker = new ProviderCircuitBreaker();

/**
 * Validates Slack, Teams, or Telegram webhook payloads for required fields and
 * provider byte/character size limits before attempting outbound dispatch.
 */
export function validateProviderPayload(
  provider: IntegrationProvider,
  payload: unknown,
): ProviderPayloadValidationResult {
  const errors: string[] = [];
  if (!payload || typeof payload !== "object") {
    return { valid: false, errors: ["Payload must be a non-null JSON object"] };
  }

  const serialized = JSON.stringify(payload);
  const byteSize = Buffer.byteLength(serialized, "utf8");
  const obj = payload as Record<string, unknown>;

  if (provider === "slack") {
    const hasText = typeof obj.text === "string" && obj.text.trim().length > 0;
    const hasBlocks = Array.isArray(obj.blocks) && obj.blocks.length > 0;
    if (!hasText && !hasBlocks) {
      errors.push("Slack payload requires non-empty 'text' or 'blocks'");
    }
    if (byteSize > SLACK_MAX_BYTES) {
      errors.push(`Slack payload size (${byteSize}B) exceeds ${SLACK_MAX_BYTES}B limit`);
    }
  } else if (provider === "teams") {
    const hasContent =
      Boolean(obj["@type"] || obj.type || obj.text) ||
      (Array.isArray(obj.attachments) && obj.attachments.length > 0);
    if (!hasContent) {
      errors.push("Teams payload requires card type, text, or attachments");
    }
    if (byteSize > TEAMS_MAX_BYTES) {
      errors.push(`Teams payload size (${byteSize}B) exceeds ${TEAMS_MAX_BYTES}B limit`);
    }
  } else if (provider === "telegram") {
    const text = typeof obj.text === "string" ? obj.text : "";
    if (!text.trim()) {
      errors.push("Telegram payload requires non-empty 'text'");
    }
    if (text.length > TELEGRAM_MAX_TEXT_LENGTH) {
      errors.push(
        `Telegram text length (${text.length}) exceeds ${TELEGRAM_MAX_TEXT_LENGTH} character limit`,
      );
    }
  } else if (provider === "discord") {
    const hasContent =
      (typeof obj.content === "string" && obj.content.trim().length > 0) ||
      (Array.isArray(obj.embeds) && obj.embeds.length > 0);
    if (!hasContent) {
      errors.push("Discord payload requires 'content' or 'embeds'");
    }
  }

  return { valid: errors.length === 0, errors };
}

export async function executeWithHalfOpenProbe<T>(
  breaker: ProviderCircuitBreaker,
  provider: IntegrationProvider | string,
  fn: () => Promise<T>,
  nowMs = Date.now(),
): Promise<{
  executed: boolean;
  state: CircuitState;
  retryAfterMs: number;
  result?: T;
  error?: string;
}> {
  const attempt = breaker.canAttempt(provider, nowMs);
  if (!attempt.allowed) {
    return { executed: false, state: attempt.state, retryAfterMs: attempt.retryAfterMs };
  }
  try {
    const result = await fn();
    breaker.recordSuccess(provider);
    return { executed: true, state: "CLOSED", retryAfterMs: 0, result };
  } catch (err) {
    const nextState = breaker.recordFailure(provider, nowMs);
    return {
      executed: true,
      state: nextState,
      retryAfterMs: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
