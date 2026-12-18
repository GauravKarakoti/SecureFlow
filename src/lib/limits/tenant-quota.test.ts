import { describe, expect, it } from "vitest";
import { evaluateTenantQuota } from "./tenant-quota";
import { evaluateInstallationQuotaWithOverride } from "./token-budget";

describe("tenant-quota (#2867)", () => {
  it("evaluates ALLOW, WARN_SOFT_LIMIT (80%+), and BLOCK_QUOTA_EXCEEDED (100%+)", () => {
    expect(evaluateTenantQuota({ used: 50, limit: 100 }).decision).toBe("ALLOW");

    const warn = evaluateTenantQuota({ used: 85, limit: 100 });
    expect(warn.decision).toBe("WARN_SOFT_LIMIT");
    expect(warn.allowed).toBe(true);
    expect(warn.percentUsed).toBe(85);

    const blocked = evaluateTenantQuota({ used: 100, limit: 100 });
    expect(blocked.decision).toBe("BLOCK_QUOTA_EXCEEDED");
    expect(blocked.allowed).toBe(false);

    expect(evaluateTenantQuota({ used: 0, limit: 0 }).allowed).toBe(false);
  });

  it("honors active admin overrides and rejects expired overrides", () => {
    const nowMs = 1_700_000_000_000;
    const active = evaluateTenantQuota({
      used: 120,
      limit: 100,
      overrideLimit: 200,
      overrideExpiresAtMs: nowMs + 60_000,
      nowMs,
    });
    expect(active.allowed).toBe(true);
    expect(active.overrideActive).toBe(true);
    expect(active.effectiveLimit).toBe(200);

    const expired = evaluateTenantQuota({
      used: 120,
      limit: 100,
      overrideLimit: 200,
      overrideExpiresAtMs: nowMs - 1_000,
      nowMs,
    });
    expect(expired.allowed).toBe(false);
    expect(expired.overrideExpired).toBe(true);
    expect(expired.effectiveLimit).toBe(100);
  });

  it("integrates with token-budget via evaluateInstallationQuotaWithOverride", () => {
    const res = evaluateInstallationQuotaWithOverride({
      usedTokens: 90_000,
      budget: 100_000,
    });
    expect(res.decision).toBe("WARN_SOFT_LIMIT");
    expect(res.allowed).toBe(true);
  });
});
