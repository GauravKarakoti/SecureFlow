import { describe, expect, it } from "vitest";
import { evaluateFeedFreshness, scoreThreatIndicatorConsensus } from "./threat-feed";
import { verifyWithThreatFeedCircuitBreaker } from "./verifier-registry";

describe("threat-feed-guard", () => {
  it("evaluates ACTIVE, DEGRADED_STALE, and CIRCUIT_OPEN_EXPIRED threat-feed states", () => {
    const now = Date.parse("2026-12-29T12:00:00Z");

    expect(
      evaluateFeedFreshness({ lastUpdatedIso: "2026-12-29T10:00:00Z", nowMs: now }).state,
    ).toBe("ACTIVE");
    expect(
      evaluateFeedFreshness({ lastUpdatedIso: "2026-12-28T20:00:00Z", nowMs: now }).state,
    ).toBe("DEGRADED_STALE");

    const expired = evaluateFeedFreshness({
      lastUpdatedIso: "2026-12-27T00:00:00Z",
      nowMs: now,
    });
    expect(expired.state).toBe("CIRCUIT_OPEN_EXPIRED");
    expect(expired.admitIndicators).toBe(false);
  });

  it("weights multi-source IOC observations so low-trust single sources cannot unilaterally block", () => {
    const lowTrustOnly = scoreThreatIndicatorConsensus(
      "cdn.example.com",
      [
        {
          indicator: "cdn.example.com",
          sourceName: "unverified-feed",
          malicious: true,
          reportedConfidence: 90,
        },
        {
          indicator: "cdn.example.com",
          sourceName: "curated-feed",
          malicious: false,
          reportedConfidence: 95,
        },
      ],
      { "unverified-feed": 0.25, "curated-feed": 3.0 },
    );
    expect(lowTrustOnly.verdict).toBe("IGNORE");

    const highTrustConfirmed = scoreThreatIndicatorConsensus(
      "evil.attacker.test",
      [
        {
          indicator: "evil.attacker.test",
          sourceName: "curated-feed",
          malicious: true,
          reportedConfidence: 95,
        },
        {
          indicator: "evil.attacker.test",
          sourceName: "partner-intel",
          malicious: true,
          reportedConfidence: 85,
        },
      ],
      { "curated-feed": 3.0, "partner-intel": 2.0 },
    );
    expect(highTrustConfirmed.verdict).toBe("BLOCK");
  });

  it("wires verifyWithThreatFeedCircuitBreaker into verifier-registry", () => {
    const now = Date.parse("2026-12-29T12:00:00Z");
    const gated = verifyWithThreatFeedCircuitBreaker(
      "2026-12-20T00:00:00Z",
      "ioc.evil.test",
      [
        {
          indicator: "ioc.evil.test",
          sourceName: "curated",
          malicious: true,
          reportedConfidence: 95,
        },
      ],
      {},
      now,
    );
    expect(gated.feedStatus.state).toBe("CIRCUIT_OPEN_EXPIRED");
    expect(gated.admitted).toBe(false);
  });
});
