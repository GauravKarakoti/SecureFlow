import { describe, expect, it } from "vitest";
import { verifyWithSecretRotationWindow } from "./verifier-registry";
import { getReplayStoreHealth, WebhookReplayStore } from "./webhook-replay-store";

describe("rotation-replay-guard", () => {
  it("accepts primary and non-expired secondary rotation secrets and rejects expired legacy keys", () => {
    const nowMs = 1_700_000_000_000;
    const primary = { keyId: "k-new", secret: "sec-new" };
    const secondary = [
      { keyId: "k-grace", secret: "sec-grace", expiresAtMs: nowMs + 60_000 },
      { keyId: "k-expired", secret: "sec-old", expiresAtMs: nowMs - 1000 },
    ];

    expect(
      verifyWithSecretRotationWindow({
        verifySecret: (s) => s === "sec-new",
        primarySecret: primary,
        secondarySecrets: secondary,
        nowMs,
      }),
    ).toEqual({ valid: true, status: "VALID_PRIMARY", matchedKeyId: "k-new" });

    expect(
      verifyWithSecretRotationWindow({
        verifySecret: (s) => s === "sec-grace",
        primarySecret: primary,
        secondarySecrets: secondary,
        nowMs,
      }),
    ).toEqual({ valid: true, status: "VALID_ROTATION_GRACE", matchedKeyId: "k-grace" });

    expect(
      verifyWithSecretRotationWindow({
        verifySecret: (s) => s === "sec-old",
        primarySecret: primary,
        secondarySecrets: secondary,
        nowMs,
      }),
    ).toEqual({ valid: false, status: "EXPIRED_LEGACY_SECRET", matchedKeyId: "k-expired" });
  });

  it("reports replay-store capacity pressure and rejects duplicate nonces", () => {
    const store = new WebhookReplayStore({ maxEntries: 4 });
    expect(store.consume("n1", 60, 1000).accepted).toBe(true);
    expect(store.consume("n1", 60, 1001).accepted).toBe(false); // duplicate replay
    expect(store.consume("n2", 60, 1002).accepted).toBe(true);
    expect(store.consume("n3", 60, 1003).accepted).toBe(true);

    const high = getReplayStoreHealth(store, 4);
    expect(high.state).toBe("HIGH_WATERMARK");

    expect(store.consume("n4", 60, 1004).accepted).toBe(true);
    const saturated = getReplayStoreHealth(store, 4);
    expect(saturated.state).toBe("SATURATED");
  });
});
