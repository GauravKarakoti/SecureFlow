import { describe, expect, it } from "vitest";
import {
  FailoverRateLimitReconciler,
  canonicalizeRateLimitSubjectKey,
  reconcileTokenBucketFailoverCarryOver,
} from "./failover-sync-guard";
import { evaluateFailoverSafeSlidingWindow } from "./sliding-window";
import { TokenBucketRateLimiter, consumeTokenBucketWithFailoverSync } from "./token-bucket";

describe("failover-sync-guard (#3380)", () => {
  it("normalizes IPv4, port-suffixed, IPv6-mapped IPv4, and X-Forwarded-For chains identically", () => {
    expect(canonicalizeRateLimitSubjectKey("203.0.113.5", "api")).toBe("api:203.0.113.5");
    expect(canonicalizeRateLimitSubjectKey("203.0.113.5:54321", "api")).toBe("api:203.0.113.5");
    expect(canonicalizeRateLimitSubjectKey("::ffff:203.0.113.5", "api")).toBe("api:203.0.113.5");
    expect(canonicalizeRateLimitSubjectKey(" [::ffff:203.0.113.5]:8443 , 9.9.9.9 ", "api")).toBe(
      "api:203.0.113.5",
    );
    expect(canonicalizeRateLimitSubjectKey(" 203.0.113.5, 198.51.100.2 ", "API")).toBe(
      "api:203.0.113.5",
    );
  });

  it("scales fallback limits by instance count and carries over consumption across failover & recovery", () => {
    const reconciler = new FailoverRateLimitReconciler();

    // Multi-instance cluster (2 instances, limit 100 -> 50 per instance), 80 already consumed in Redis -> 40 carried per instance
    const multiState = reconciler.beginFallbackToMemory({
      key: "tenant-alpha:1.2.3.4:5555",
      nominalLimit: 100,
      estimatedInstances: 2,
      primaryUsedCount: 80,
      carryOverRatio: 1,
      nowMs: 1_000,
    });
    expect(multiState.effectiveFallbackLimit).toBe(50);
    expect(multiState.carriedUsed).toBe(40);
    expect(multiState.remainingInFallback).toBe(10);

    // Zero or 1-instance deployment preserves 100% nominal quota
    const singleState = reconciler.beginFallbackToMemory({
      key: "single-node",
      nominalLimit: 100,
      estimatedInstances: 0,
      primaryUsedCount: 95,
    });
    expect(singleState.effectiveFallbackLimit).toBe(100);
    expect(singleState.carriedUsed).toBe(95);
    expect(singleState.remainingInFallback).toBe(5);

    for (let i = 0; i < 5; i++) {
      expect(reconciler.recordFallbackConsumption("single-node").allowed).toBe(true);
    }
    expect(reconciler.recordFallbackConsumption("single-node").allowed).toBe(false);

    const recovered = reconciler.reconcileRecoveryToPrimary({
      key: "single-node",
      primaryLimit: 100,
      priorPrimaryUsed: 95,
    });
    expect(recovered.outageDeltaConsumed).toBe(5);
    expect(recovered.reconciledPrimaryUsed).toBe(100);
    expect(recovered.remainingPrimary).toBe(0);
    expect(recovered.overLimit).toBe(true);
  });

  it("clamps token-bucket recovery deltas safely and wires into sliding-window & token-bucket", () => {
    const clamped = reconcileTokenBucketFailoverCarryOver({
      key: "::ffff:198.51.100.7",
      capacity: 10,
      remainingTokensInPrimary: 2,
      outageDeltaConsumed: 50,
    });
    expect(clamped.allowed).toBe(false);
    expect(clamped.availableAfterCarryOver).toBe(0);
    expect(clamped.remainingTokens).toBe(0);

    const reconciler = new FailoverRateLimitReconciler();
    reconciler.beginFallbackToMemory({
      key: "198.51.100.7",
      nominalLimit: 10,
      estimatedInstances: 1,
      primaryUsedCount: 9,
    });
    const sw1 = evaluateFailoverSafeSlidingWindow({
      key: "198.51.100.7:1234",
      reconciler,
    });
    expect(sw1.allowed).toBe(true);
    expect(sw1.remaining).toBe(0);

    const sw2 = evaluateFailoverSafeSlidingWindow({
      key: "::ffff:198.51.100.7",
      reconciler,
    });
    expect(sw2.allowed).toBe(false);

    const limiter = new TokenBucketRateLimiter();
    const tb = consumeTokenBucketWithFailoverSync(limiter, {
      rawSubject: "198.51.100.7:9999",
      scopePrefix: "scan",
      capacity: 4,
      windowSeconds: 60,
      failoverRemainingPrimary: 1,
      outageDeltaConsumed: 0,
      now: 10_000,
    });
    expect(tb.allowed).toBe(true);
    expect(tb.canonicalKey).toBe("scan:198.51.100.7");
  });
});
