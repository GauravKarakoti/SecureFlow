export interface BreakglassPolicyInput {
  ticketId?: string | null;
  reason?: string | null;
  grantedAtMs: number;
  expiresAtMs: number;
  nowMs?: number;
  maxTtlMs?: number;
  minReasonLength?: number;
}

export type BreakglassAuditCode =
  | "VALID"
  | "MISSING_TICKET_ID"
  | "INSUFFICIENT_REASON"
  | "EXPIRED"
  | "TTL_EXCEEDS_MAX";

export interface BreakglassAuditResult {
  valid: boolean;
  code: BreakglassAuditCode;
  remainingMs: number;
}

export function validateBreakglassOverridePolicy(
  input: BreakglassPolicyInput,
): BreakglassAuditResult {
  const nowMs = input.nowMs ?? Date.now();
  const maxTtlMs = Math.max(60_000, input.maxTtlMs ?? 4 * 60 * 60 * 1000);
  const minReasonLen = Math.max(1, input.minReasonLength ?? 12);

  if (!input.ticketId || !input.ticketId.trim()) {
    return { valid: false, code: "MISSING_TICKET_ID", remainingMs: 0 };
  }

  if (!input.reason || input.reason.trim().length < minReasonLen) {
    return { valid: false, code: "INSUFFICIENT_REASON", remainingMs: 0 };
  }

  const ttl = input.expiresAtMs - input.grantedAtMs;
  if (ttl > maxTtlMs) {
    return { valid: false, code: "TTL_EXCEEDS_MAX", remainingMs: 0 };
  }

  if (nowMs >= input.expiresAtMs) {
    return { valid: false, code: "EXPIRED", remainingMs: 0 };
  }

  return {
    valid: true,
    code: "VALID",
    remainingMs: input.expiresAtMs - nowMs,
  };
}
