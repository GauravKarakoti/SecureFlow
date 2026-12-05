import { describe, expect, it } from "vitest";
import {
  createReplayNonceCache,
  parseVersionedSignatureHeader,
  signVersionedWebhookPayload,
  verifyVersionedWebhookSignature,
} from "./outbound-replay-guard";

describe("outbound-replay-guard (#2443)", () => {
  it("signs and verifies v2 timestamped headers with dual-secret rotation", () => {
    const signed = signVersionedWebhookPayload({
      payload: JSON.stringify({ ok: true }),
      secret: "whsec_old_secret",
      eventId: "evt_123",
      timestampSeconds: 1_700_000_000,
      nonce: "nonce-abc",
    });

    expect(parseVersionedSignatureHeader(signed.header)).toEqual({
      timestampSeconds: 1_700_000_000,
      v1: signed.v1,
    });

    const verified = verifyVersionedWebhookSignature({
      payload: JSON.stringify({ ok: true }),
      header: signed.header,
      secret: "whsec_new_secret",
      secondarySecret: "whsec_old_secret",
      eventId: "evt_123",
      nonce: "nonce-abc",
      nowSeconds: 1_700_000_050,
    });
    expect(verified).toEqual({ valid: true, matchedKey: "secondary" });
  });

  it("rejects expired timestamps and replayed nonces", () => {
    const cache = createReplayNonceCache({ maxEntries: 10, ttlSeconds: 300 });
    const signed = signVersionedWebhookPayload({
      payload: '{"a":1}',
      secret: "whsec_primary",
      eventId: "evt_456",
      timestampSeconds: 1_700_000_000,
      nonce: "nonce-1",
    });

    expect(
      verifyVersionedWebhookSignature({
        payload: '{"a":1}',
        header: signed.header,
        secret: "whsec_primary",
        eventId: "evt_456",
        nonce: "nonce-1",
        nowSeconds: 1_700_000_500,
        toleranceSeconds: 300,
      }),
    ).toEqual({ valid: false, reason: "TIMESTAMP_OUT_OF_WINDOW", matchedKey: "none" });

    const first = verifyVersionedWebhookSignature({
      payload: '{"a":1}',
      header: signed.header,
      secret: "whsec_primary",
      eventId: "evt_456",
      nonce: "nonce-1",
      nowSeconds: 1_700_000_010,
      nonceCache: cache,
    });
    expect(first).toEqual({ valid: true, matchedKey: "primary" });

    const replay = verifyVersionedWebhookSignature({
      payload: '{"a":1}',
      header: signed.header,
      secret: "whsec_primary",
      eventId: "evt_456",
      nonce: "nonce-1",
      nowSeconds: 1_700_000_020,
      nonceCache: cache,
    });
    expect(replay).toEqual({ valid: false, reason: "REPLAYED_NONCE", matchedKey: "primary" });
  });
});
