import { describe, expect, it } from "vitest";
import { buildPrivacyExportManifest, verifyGdprExportManifest } from "./export-manifest";
import { evaluateSessionActionPlan } from "./session-anomaly-guard";

describe("gdpr-session-verifier", () => {
  it("flags incomplete GDPR export manifests and accepts complete manifests with valid SHA-256 digests", () => {
    const completeManifest = buildPrivacyExportManifest({
      profile: { id: "u1", email: "alice@example.com" },
      repositories: [{ id: "r1" }],
      findings: [],
      auditLogs: [{ id: "a1" }],
    });
    expect(verifyGdprExportManifest(completeManifest)).toEqual({
      complete: true,
      missingDomains: [],
      invalidChecksumSections: [],
      invalidArchiveChecksum: false,
    });

    const incompleteManifest = buildPrivacyExportManifest({
      profile: { id: "u1" },
    });
    const check = verifyGdprExportManifest(incompleteManifest);
    expect(check.complete).toBe(false);
    expect(check.missingDomains).toEqual(["repositories", "findings", "auditLogs"]);
  });

  it("produces ALLOW, STEP_UP_AUTH, and REVOKE_SESSION actions from anomaly and velocity signals", () => {
    const baseline = {
      userAgent: "Mozilla/5.0 Chrome/120.0",
      ipAddress: "203.0.113.10",
    };

    expect(
      evaluateSessionActionPlan({
        sessionId: "sess-ok",
        baseline,
        current: { userAgent: "Mozilla/5.0 Chrome/121.0", ipAddress: "203.0.113.42" },
      }),
    ).toMatchObject({ action: "ALLOW", score: 0 });

    expect(
      evaluateSessionActionPlan({
        sessionId: "sess-stepup",
        baseline,
        current: { userAgent: "Mozilla/5.0 Chrome/121.0", ipAddress: "198.51.100.5" },
      }),
    ).toMatchObject({ action: "STEP_UP_AUTH", score: 45 });

    const revoked = evaluateSessionActionPlan({
      sessionId: "sess-revoke",
      baseline,
      current: { userAgent: "Mozilla/5.0 Firefox/122.0", ipAddress: "198.51.100.5" },
      travelSpeedKmh: 2400,
    });
    expect(revoked.action).toBe("REVOKE_SESSION");
    expect(revoked.score).toBe(100);
    expect(revoked.reasons).toContain("IMPOSSIBLE_TRAVEL_VELOCITY");
  });
});
