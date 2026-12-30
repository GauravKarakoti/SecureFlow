import { describe, expect, it } from "vitest";
import {
  decryptAadFindingEnvelope,
  encryptAadFindingEnvelope,
  rotateAadFindingEnvelope,
} from "./finding-encryption";
import { signFindingEnvelopeHmac, verifyFindingEnvelopeHmac } from "./hmacSigner";

describe("envelope-rotation-guard", () => {
  const keyRing = {
    k1: "legacy-key-material-32bytes-0001",
    k2: "active-key-material-32bytes-0002",
  };
  const aad = "finding-42:tenant-org1";

  it("encrypts, verifies AAD binding, and rotates AES-256-GCM envelopes across keys", () => {
    const env = encryptAadFindingEnvelope("SELECT * FROM users WHERE id=" + "1", keyRing, {
      activeKeyId: "k1",
      aad,
    });
    expect(env.keyId).toBe("k1");

    // Cross-tenant AAD mismatch fails AEAD auth tag
    expect(decryptAadFindingEnvelope(env, keyRing, { aad: "finding-42:tenant-evil" })).toEqual({
      ok: false,
      code: "AEAD_AUTH_FAILED",
    });

    // Missing key ID returns UNKNOWN_KEY_ID
    expect(decryptAadFindingEnvelope(env, { k2: keyRing.k2 }, { aad })).toEqual({
      ok: false,
      code: "UNKNOWN_KEY_ID",
    });

    // Rotate k1 -> k2 cleanly
    const rotated = rotateAadFindingEnvelope(env, keyRing, "k2", aad);
    expect(rotated.ok).toBe(true);
    if (!rotated.ok) return;
    expect(rotated.envelope.keyId).toBe("k2");

    // Old k1 alone is no longer needed; k2 decrypts it
    const dec = decryptAadFindingEnvelope(rotated.envelope, { k2: keyRing.k2 }, { aad });
    expect(dec).toEqual({ ok: true, plaintext: "SELECT * FROM users WHERE id=1" });
  });

  it("signs and constant-time verifies envelope HMAC tags via hmacSigner", () => {
    const env = encryptAadFindingEnvelope("secret-snippet", keyRing, {
      activeKeyId: "k2",
      aad,
    });
    const hmacSecret = "hmac-envelope-integrity-secret-3294";
    const sig = signFindingEnvelopeHmac(env, hmacSecret);
    expect(verifyFindingEnvelopeHmac(env, sig, hmacSecret)).toBe(true);
    expect(verifyFindingEnvelopeHmac({ ...env, keyId: "k1" }, sig, hmacSecret)).toBe(false);
  });
});
