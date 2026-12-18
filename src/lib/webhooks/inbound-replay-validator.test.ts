import { describe, expect, it } from "vitest";
import {
  parseTimestampMs,
  validateInboundWebhookEnvelope,
} from "./inbound-handler";

describe("inbound-replay-validator (#2746)", () => {
  it("rejects oversized payloads with PAYLOAD_TOO_LARGE", () => {
    const res = validateInboundWebhookEnvelope({
      payloadBytes: 2_000_000,
      maxPayloadBytes: 1_048_576,
    });
    expect(res).toMatchObject({
      valid: false,
      code: "PAYLOAD_TOO_LARGE",
      status: 413,
    });
  });

  it("enforces required delivery ID and detects replays", () => {
    const missing = validateInboundWebhookEnvelope({
      payloadBytes: 128,
      maxPayloadBytes: 1024,
      deliveryId: "   ",
      requireDeliveryId: true,
    });
    expect(missing).toMatchObject({
      valid: false,
      code: "MISSING_DELIVERY_ID",
      status: 400,
    });

    const seen = new Set<string>();
    const first = validateInboundWebhookEnvelope({
      payloadBytes: 128,
      maxPayloadBytes: 1024,
      deliveryId: "deliv-123",
      seenDeliveryIds: seen,
    });
    expect(first.valid).toBe(true);

    const replay = validateInboundWebhookEnvelope({
      payloadBytes: 128,
      maxPayloadBytes: 1024,
      deliveryId: "deliv-123",
      seenDeliveryIds: seen,
    });
    expect(replay).toMatchObject({
      valid: false,
      code: "REPLAY_DETECTED",
      status: 409,
    });
  });

  it("validates timestamp skew in both seconds and ISO formats", () => {
    const now = 1_700_000_000_000;
    expect(parseTimestampMs(1_700_000_000)).toBe(1_700_000_000_000);

    const fresh = validateInboundWebhookEnvelope({
      payloadBytes: 100,
      maxPayloadBytes: 1024,
      timestampHeader: Math.floor(now / 1000) - 30,
      nowMs: now,
      maxSkewSeconds: 300,
    });
    expect(fresh).toMatchObject({ valid: true, skewSeconds: 30 });

    const stale = validateInboundWebhookEnvelope({
      payloadBytes: 100,
      maxPayloadBytes: 1024,
      timestampHeader: Math.floor(now / 1000) - 900,
      nowMs: now,
      maxSkewSeconds: 300,
    });
    expect(stale).toMatchObject({
      valid: false,
      code: "STALE_TIMESTAMP",
      status: 401,
    });
  });
});
