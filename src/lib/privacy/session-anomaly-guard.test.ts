import { afterEach, describe, expect, it } from "vitest";
import {
  _clearRevokedUsersForTest,
  isUserSessionRevoked,
  validateSessionWithAnomalyGuard,
} from "./session-revocation";
import {
  enforceConcurrentSessionCap,
  evaluateSessionAnomaly,
} from "./session-anomaly-guard";

describe("session-anomaly-guard (#2815)", () => {
  afterEach(() => {
    _clearRevokedUsersForTest();
  });

  it("tolerates benign browser patch updates and flags combined UA + IP jumps", () => {
    const benign = evaluateSessionAnomaly({
      baseline: {
        userAgent: "Mozilla/5.0 Chrome/131.0.6778.10",
        ipAddress: "203.0.113.42",
      },
      current: {
        userAgent: "Mozilla/5.0 Chrome/131.0.6778.99",
        ipAddress: "203.0.113.88",
      },
    });
    expect(benign.anomalous).toBe(false);
    expect(benign.score).toBe(0);

    const hijack = evaluateSessionAnomaly({
      baseline: {
        userAgent: "Mozilla/5.0 Chrome/131.0.6778.10",
        ipAddress: "203.0.113.42",
      },
      current: {
        userAgent: "curl/8.5.0",
        ipAddress: "198.51.100.7",
      },
    });
    expect(hijack.anomalous).toBe(true);
    expect(hijack.score).toBe(100);
    expect(hijack.reasons).toEqual([
      "USER_AGENT_FAMILY_DRIFT",
      "IP_SUBNET_JUMP",
    ]);
  });

  it("evicts oldest idle sessions beyond maxConcurrentSessions", () => {
    const { retained, evicted } = enforceConcurrentSessionCap(
      [
        { sessionId: "s1", lastActiveAtMs: 100, createdAtMs: 50 },
        { sessionId: "s2", lastActiveAtMs: 300, createdAtMs: 100 },
        { sessionId: "s3", lastActiveAtMs: 200, createdAtMs: 150 },
      ],
      2,
    );
    expect(retained.map((s) => s.sessionId)).toEqual(["s2", "s3"]);
    expect(evicted.map((s) => s.sessionId)).toEqual(["s1"]);
  });

  it("auto-revokes user session via validateSessionWithAnomalyGuard on anomaly", async () => {
    const res = await validateSessionWithAnomalyGuard({
      userId: "user-2815",
      baseline: { userAgent: "Mozilla/5.0 Chrome/131.0.1", ipAddress: "10.0.0.5" },
      current: { userAgent: "python-requests/2.31.0", ipAddress: "198.51.100.9" },
    });
    expect(res.allowed).toBe(false);
    expect(res.reason).toBe("ANOMALY_REVOKED");
    expect(await isUserSessionRevoked("user-2815")).toBe(true);
  });
});
