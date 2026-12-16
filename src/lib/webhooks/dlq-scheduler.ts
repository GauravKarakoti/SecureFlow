import { createHash } from "node:crypto";
import type { DeadLetterEntry } from "./dlq";
import { evaluateEndpointCircuitGate } from "./dlq-probe-coordinator";

export type DlqScheduleAction = "SCHEDULE_RETRY" | "QUARANTINE_POISON" | "TRIP_ENDPOINT_CIRCUIT";

export interface DlqBackoffOptions {
  baseDelayMs?: number;
  maxDelayMs?: number;
  jitterRatio?: number;
  seedKey?: string;
}

export interface DlqScheduleDecision {
  dlqId: string;
  webhookId: string;
  action: DlqScheduleAction;
  delayMs: number;
  nextRetryAtIso: string | null;
  remainingRetries: number;
  reason: string;
}

const POISON_CLIENT_STATUSES = new Set([400, 401, 403, 404, 410, 422]);

function deterministicJitterFactor(seedKey: string, attempt: number): number {
  const digest = createHash("sha256").update(`${seedKey}:${attempt}`).digest();
  const intVal = digest.readUInt32BE(0);
  return intVal / 0xffffffff;
}

export function computeDlqBackoffDelayMs(
  attempt: number,
  options: DlqBackoffOptions = {},
): number {
  const base = Math.max(100, Math.floor(options.baseDelayMs ?? 2_000));
  const maxDelay = Math.max(base, Math.floor(options.maxDelayMs ?? 300_000));
  const jitterRatio = Math.max(0, Math.min(0.5, options.jitterRatio ?? 0.25));
  const exp = Math.min(maxDelay, base * Math.pow(2, Math.max(0, Math.floor(attempt) - 1)));
  if (jitterRatio === 0) return Math.round(exp);

  const factor = deterministicJitterFactor(options.seedKey ?? "dlq", attempt);
  const spread = exp * jitterRatio;
  const jittered = exp - spread / 2 + factor * spread;
  return Math.min(maxDelay, Math.max(base, Math.round(jittered)));
}

export function scheduleDlqRedelivery(
  entry: Pick<DeadLetterEntry, "id" | "webhookId" | "attempts" | "statusCode" | "circuitBroken">,
  options: DlqBackoffOptions & {
    maxAttempts?: number;
    consecutiveEndpointFailures?: number;
    circuitTripThreshold?: number;
    endpointUrl?: string;
    nowMs?: number;
  } = {},
): DlqScheduleDecision {
  const maxAttempts = Math.max(1, Math.floor(options.maxAttempts ?? 5));
  const circuitThreshold = Math.max(1, Math.floor(options.circuitTripThreshold ?? 5));
  const nowMs = options.nowMs ?? Date.now();
  const remainingRetries = Math.max(0, maxAttempts - entry.attempts);

  if (entry.statusCode !== null && POISON_CLIENT_STATUSES.has(entry.statusCode)) {
    return {
      dlqId: entry.id,
      webhookId: entry.webhookId,
      action: "QUARANTINE_POISON",
      delayMs: 0,
      nextRetryAtIso: null,
      remainingRetries: 0,
      reason: `Permanent 4xx poison status (${entry.statusCode})`,
    };
  }

  if (entry.attempts >= maxAttempts) {
    return {
      dlqId: entry.id,
      webhookId: entry.webhookId,
      action: "QUARANTINE_POISON",
      delayMs: 0,
      nextRetryAtIso: null,
      remainingRetries: 0,
      reason: `Exhausted retry budget (${entry.attempts}/${maxAttempts})`,
    };
  }

  const circuitGate = options.endpointUrl
    ? evaluateEndpointCircuitGate(options.endpointUrl)
    : null;

  if (
    entry.circuitBroken ||
    (circuitGate && !circuitGate.allowDelivery) ||
    (typeof options.consecutiveEndpointFailures === "number" &&
      options.consecutiveEndpointFailures >= circuitThreshold)
  ) {
    return {
      dlqId: entry.id,
      webhookId: entry.webhookId,
      action: "TRIP_ENDPOINT_CIRCUIT",
      delayMs: 0,
      nextRetryAtIso: null,
      remainingRetries,
      reason:
        circuitGate && !circuitGate.allowDelivery
          ? circuitGate.reason
          : `Endpoint circuit tripped after ${options.consecutiveEndpointFailures ?? circuitThreshold} consecutive failures`,
    };
  }

  const delayMs = computeDlqBackoffDelayMs(entry.attempts + 1, {
    ...options,
    seedKey: options.seedKey ?? entry.id,
  });

  return {
    dlqId: entry.id,
    webhookId: entry.webhookId,
    action: "SCHEDULE_RETRY",
    delayMs,
    nextRetryAtIso: new Date(nowMs + delayMs).toISOString(),
    remainingRetries,
    reason: circuitGate?.isHalfOpenProbe
      ? `Scheduled HALF_OPEN canary probe attempt ${entry.attempts + 1}/${maxAttempts}`
      : `Scheduled attempt ${entry.attempts + 1}/${maxAttempts}`,
  };
}
