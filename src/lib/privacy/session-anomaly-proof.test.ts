import { describe, expect, it } from "vitest";
import { evaluateSessionBindingWithImpossibleTravel } from "./session-anomaly-guard";
import { revokeUserSessionsWithProof } from "./session-revocation";
import { verifyCascadeRevocationReceipt } from "./session-anomaly-proof";

describe("session-anomaly-proof", () => {
  it("classifies ALLOW, STEP_UP_MFA, and REVOKE_SESSION including impossible travel", () => {
    const clean = evaluateSessionBindingWithImpossibleTravel({
      baseline: { userAgent: "Chrome/120.0", ipAddress: "10.0.1.5" },
      current: { userAgent: "Chrome/121.0", ipAddress: "10.0.1.44" },
      distanceKm: 5,
      elapsedMinutes: 30,
    });
    expect(clean.action).toBe("ALLOW");

    const stepUp = evaluateSessionBindingWithImpossibleTravel({
      baseline: { userAgent: "Chrome/120.0", ipAddress: "10.0.1.5" },
      current: { userAgent: "Firefox/118.0", ipAddress: "10.0.1.5" },
    });
    expect(stepUp.action).toBe("STEP_UP_MFA");

    const travel = evaluateSessionBindingWithImpossibleTravel({
      baseline: { userAgent: "Chrome/120.0", ipAddress: "10.0.1.5" },
      current: { userAgent: "Chrome/120.0", ipAddress: "198.51.100.9" },
      distanceKm: 5000,
      elapsedMinutes: 10,
    });
    expect(travel.impossibleTravel).toBe(true);
    expect(travel.action).toBe("REVOKE_SESSION");
  });

  it("generates and verifies PII-free cascade-revocation receipts via session-revocation", async () => {
    const receipt = await revokeUserSessionsWithProof(
      "user-raw-email@example.com",
      ["sess-b", "sess-a", "sess-a"],
      1_700_000_000_000,
    );
    expect(receipt.revokedSessionIds).toEqual(["sess-a", "sess-b"]);
    expect(receipt.userDigest).not.toContain("user-raw-email@example.com");
    expect(verifyCascadeRevocationReceipt(receipt)).toBe(true);
    expect(
      verifyCascadeRevocationReceipt({
        ...receipt,
        revokedSessionIds: ["sess-a", "sess-tampered"],
      }),
    ).toBe(false);
  });
});
