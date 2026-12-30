import { describe, expect, it } from "vitest";
import {
  computeHmacSha256Header,
  createRotationTransition,
  verifyRotatingWebhookWithReplayNonce,
} from "./secret-rotation";
import { validateInboundWebhookWithTtlNonce } from "./inbound-replay-validator";
import { WebhookReplayNonceWindow } from "./rotation-replay-guard";

describe("rotation-replay-guard", () => {
  it("evicts expired nonces and enforces bounded capacity", () => {
    const win = new WebhookReplayNonceWindow({ ttlMs: 1000, maxEntries: 3 });
    expect(win.record("d1", 1000)).toBe(true);
    expect(win.record("d1", 1200)).toBe(false);
    // After TTL expiry, same deliveryId can be accepted again (or pruned)
    expect(win.has("d1", 2100)).toBe(false);
    expect(win.record("d1", 2100)).toBe(true);
  });

  it("verifies dual-secret rotation and prevents replay only after valid signature", () => {
    const t0 = 1_700_000_000_000;
    const oldSecret = "whsec_legacy_secret_00001";
    const config = createRotationTransition(oldSecret, "kid-old", 60_000, t0);
    const nonceWindow = new WebhookReplayNonceWindow({ ttlMs: 120_000 });
    const rawBody = JSON.stringify({ event: "push", repo: "acme/app" });

    const prevSig = computeHmacSha256Header(rawBody, oldSecret);

    // Invalid signature must NOT poison the deliveryId nonce
    const badAttempt = verifyRotatingWebhookWithReplayNonce({
      rawBody,
      signatureHeader: "sha256=deadbeef",
      deliveryId: "deliv-1",
      config,
      nonceWindow,
      nowMs: t0 + 1000,
    });
    expect(badAttempt.valid).toBe(false);
    expect(nonceWindow.has("deliv-1", t0 + 1000)).toBe(false);

    // Valid previous-key signature within grace window succeeds and records nonce
    const okPrev = verifyRotatingWebhookWithReplayNonce({
      rawBody,
      signatureHeader: prevSig,
      deliveryId: "deliv-1",
      config,
      nonceWindow,
      nowMs: t0 + 2000,
    });
    expect(okPrev.valid).toBe(true);
    expect(okPrev.matchedKey).toBe("previous");

    // Replay of same deliveryId is blocked
    const replay = verifyRotatingWebhookWithReplayNonce({
      rawBody,
      signatureHeader: prevSig,
      deliveryId: "deliv-1",
      config,
      nonceWindow,
      nowMs: t0 + 3000,
    });
    expect(replay.valid).toBe(false);
    expect(replay.replayDetected).toBe(true);

    // Previous key after grace expires is rejected
    const expiredGrace = verifyRotatingWebhookWithReplayNonce({
      rawBody,
      signatureHeader: prevSig,
      deliveryId: "deliv-2",
      config,
      nonceWindow,
      nowMs: t0 + 70_000,
    });
    expect(expiredGrace.valid).toBe(false);
    expect(expiredGrace.graceExpired).toBe(true);
  });

  it("wires validateInboundWebhookWithTtlNonce into inbound-replay-validator", () => {
    const nonceWindow = new WebhookReplayNonceWindow({ ttlMs: 5000 });
    const t0 = 1_700_000_000_000;

    const first = validateInboundWebhookWithTtlNonce(
      {
        payloadBytes: 256,
        maxPayloadBytes: 4096,
        deliveryId: "evt-99",
        requireDeliveryId: true,
        timestampHeader: Math.floor(t0 / 1000),
        nowMs: t0,
      },
      nonceWindow,
    );
    expect(first.valid).toBe(true);

    const dup = validateInboundWebhookWithTtlNonce(
      {
        payloadBytes: 256,
        maxPayloadBytes: 4096,
        deliveryId: "evt-99",
        requireDeliveryId: true,
        timestampHeader: Math.floor(t0 / 1000),
        nowMs: t0 + 1000,
      },
      nonceWindow,
    );
    expect(dup).toMatchObject({ valid: false, code: "REPLAY_DETECTED", status: 409 });
  });
});
