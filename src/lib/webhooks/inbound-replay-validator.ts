/**
 * Deterministic inbound webhook payload-size, timestamp-skew, and replay
 * validator (#2746).
 */
import type { WebhookReplayNonceWindow } from "./rotation-replay-guard";

export type InboundRejectionCode =
  "PAYLOAD_TOO_LARGE" | "MISSING_DELIVERY_ID" | "STALE_TIMESTAMP" | "REPLAY_DETECTED";

export interface InboundEnvelopeValidationInput {
  payloadBytes: number;
  maxPayloadBytes: number;
  deliveryId?: string | null;
  requireDeliveryId?: boolean;
  timestampHeader?: string | number | null;
  nowMs?: number;
  maxSkewSeconds?: number;
  seenDeliveryIds?: Set<string>;
}

export type InboundEnvelopeValidationResult =
  | { valid: true; deliveryId: string | null; skewSeconds: number | null }
  | { valid: false; code: InboundRejectionCode; status: number; message: string };

export function parseTimestampMs(raw: string | number | null | undefined): number | null {
  if (raw === null || raw === undefined) return null;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw)) return null;
    return raw < 1e12 ? raw * 1000 : raw;
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const num = Number(trimmed);
  if (Number.isFinite(num)) {
    return num < 1e12 ? num * 1000 : num;
  }
  const parsed = Date.parse(trimmed);
  return Number.isFinite(parsed) ? parsed : null;
}

export function validateInboundWebhookEnvelope(
  input: InboundEnvelopeValidationInput,
): InboundEnvelopeValidationResult {
  if (input.payloadBytes > input.maxPayloadBytes) {
    return {
      valid: false,
      code: "PAYLOAD_TOO_LARGE",
      status: 413,
      message: `Webhook payload (${input.payloadBytes} bytes) exceeds limit (${input.maxPayloadBytes} bytes).`,
    };
  }

  const deliveryId = input.deliveryId?.trim() || null;
  if (input.requireDeliveryId && !deliveryId) {
    return {
      valid: false,
      code: "MISSING_DELIVERY_ID",
      status: 400,
      message: "Missing required webhook delivery identifier.",
    };
  }

  let skewSeconds: number | null = null;
  if (
    input.timestampHeader !== undefined &&
    input.timestampHeader !== null &&
    input.timestampHeader !== ""
  ) {
    const tsMs = parseTimestampMs(input.timestampHeader);
    const nowMs = input.nowMs ?? Date.now();
    const maxSkew = input.maxSkewSeconds ?? 300;
    if (tsMs === null) {
      return {
        valid: false,
        code: "STALE_TIMESTAMP",
        status: 401,
        message: "Invalid webhook delivery timestamp.",
      };
    }
    skewSeconds = Math.abs(nowMs - tsMs) / 1000;
    if (skewSeconds > maxSkew) {
      return {
        valid: false,
        code: "STALE_TIMESTAMP",
        status: 401,
        message: `Webhook timestamp skew (${Math.round(skewSeconds)}s) exceeds tolerance (${maxSkew}s).`,
      };
    }
  }

  if (deliveryId && input.seenDeliveryIds) {
    if (input.seenDeliveryIds.has(deliveryId)) {
      return {
        valid: false,
        code: "REPLAY_DETECTED",
        status: 409,
        message: `Duplicate webhook delivery detected (${deliveryId}).`,
      };
    }
    input.seenDeliveryIds.add(deliveryId);
  }

  return { valid: true, deliveryId, skewSeconds };
}

export function validateInboundWebhookWithTtlNonce(
  input: Omit<InboundEnvelopeValidationInput, "seenDeliveryIds">,
  nonceWindow: WebhookReplayNonceWindow,
): InboundEnvelopeValidationResult {
  const nowMs = input.nowMs ?? Date.now();
  const base = validateInboundWebhookEnvelope({
    ...input,
    nowMs,
  });
  if (!base.valid) return base;

  if (base.deliveryId && !nonceWindow.record(base.deliveryId, nowMs)) {
    return {
      valid: false,
      code: "REPLAY_DETECTED",
      status: 409,
      message: `Duplicate webhook delivery detected (${base.deliveryId}).`,
    };
  }
  return base;
}
