import { describe, expect, it } from "vitest";
import {
  generateEd25519IntentKeyPair,
  generateEnvelopeNonce,
  isValidEnvelopeNonce,
  signIntentEnvelope,
  verifyIntentEnvelope,
} from "./intent-nonce-guard";
import { declareAndSignIntentEnvelope, verifySignedIntentWithPolicy } from "./intent-signing";
import { createIntentReplayCache } from "./intent-verifier";

describe("Ed25519/HMAC intent-envelope signer & replay-nonce policy verifier", () => {
  const hmacKey = "super-secret-armoriq-hmac-signing-key-32b";
  const plan = {
    goal: "Generate minimal fix patch for SQLi",
    proposedTools: ["generateUnifiedDiff"],
    targetPaths: ["src/api/users.ts"],
  };

  it("signs and verifies Ed25519 envelopes and detects tampering or wrong public key", () => {
    const pairA = generateEd25519IntentKeyPair();
    const pairB = generateEd25519IntentKeyPair();
    const now = 1_760_000_000_000;

    const envelope = signIntentEnvelope(
      {
        intentId: "intent_1",
        agentId: "armoriq-remediator",
        intentHash: "abc123",
        issuedAtMs: now,
        ttlMs: 60_000,
      },
      { alg: "Ed25519", privateKeyPem: pairA.privateKeyPem, keyId: "k-ed-1" },
    );

    expect(
      verifyIntentEnvelope(
        envelope,
        { alg: "Ed25519", publicKeyPem: pairA.publicKeyPem },
        { nowMs: now + 5_000, expectedIntentId: "intent_1", expectedIntentHash: "abc123" },
      ).valid,
    ).toBe(true);

    expect(
      verifyIntentEnvelope(
        envelope,
        { alg: "Ed25519", publicKeyPem: pairB.publicKeyPem },
        { nowMs: now },
      ).reasonCode,
    ).toBe("INVALID_SIGNATURE");

    const tampered = { ...envelope, claims: { ...envelope.claims, agentId: "rogue-agent" } };
    expect(
      verifyIntentEnvelope(
        tampered,
        { alg: "Ed25519", publicKeyPem: pairA.publicKeyPem },
        { nowMs: now },
      ).reasonCode,
    ).toBe("INVALID_SIGNATURE");
  });

  it("enforces nonce format, future clock-skew limit, and expiry bounds for HS256 envelopes", () => {
    const nonce = generateEnvelopeNonce();
    expect(isValidEnvelopeNonce(nonce)).toBe(true);
    expect(isValidEnvelopeNonce("short")).toBe(false);

    const now = 1_760_000_000_000;
    const envelope = signIntentEnvelope(
      {
        intentId: "intent_hs",
        agentId: "armoriq-remediator",
        intentHash: "deadbeef",
        nonce,
        issuedAtMs: now,
        ttlMs: 10_000,
      },
      { alg: "HS256", hmacSecret: hmacKey },
    );

    expect(
      verifyIntentEnvelope(
        envelope,
        { alg: "HS256", hmacSecret: hmacKey },
        { nowMs: now - 60_000, maxClockSkewMs: 10_000 },
      ).reasonCode,
    ).toBe("CLOCK_SKEW_FUTURE");

    expect(
      verifyIntentEnvelope(
        envelope,
        { alg: "HS256", hmacSecret: hmacKey },
        { nowMs: now + 90_000, maxClockSkewMs: 1_000 },
      ).reasonCode,
    ).toBe("WINDOW_EXPIRED");
  });

  it("integrates Ed25519 signed envelopes & composite nonce replay protection into declareAndSignIntentEnvelope and verifySignedIntentWithPolicy", () => {
    const pair = generateEd25519IntentKeyPair();
    const cache = createIntentReplayCache({ maxEntries: 100, ttlMs: 120_000 });

    const signed = declareAndSignIntentEnvelope("armoriq-remediator", plan, {
      hmacKey,
      envelopeCredentials: { alg: "Ed25519", privateKeyPem: pair.privateKeyPem, keyId: "primary" },
    });

    const firstCheck = verifySignedIntentWithPolicy(signed, {
      signingKey: hmacKey,
      envelopeCredentials: { alg: "Ed25519", publicKeyPem: pair.publicKeyPem },
      replayCache: cache,
    });
    expect(firstCheck.valid).toBe(true);

    // Same intent + nonce must be blocked on replay
    const replayCheck = verifySignedIntentWithPolicy(signed, {
      signingKey: hmacKey,
      envelopeCredentials: { alg: "Ed25519", publicKeyPem: pair.publicKeyPem },
      replayCache: cache,
    });
    expect(replayCheck.valid).toBe(false);
    expect(replayCheck.reason).toContain("replayed");
  });
});
