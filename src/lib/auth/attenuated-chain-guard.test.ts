import { describe, expect, it } from "vitest";
import { attenuateScopesStrictChain } from "./scope-attenuation";
import { validateDelegatedChain } from "./delegation-validator";

describe("attenuated-chain-guard", () => {
  const now = 1_700_000_000_000;

  it("allows monotonically narrowing scopes and expiries within maxDepth", () => {
    const res = validateDelegatedChain(
      [
        { tokenId: "tok-root", scopes: ["findings:*", "scans:read"], expiresAt: now + 60_000 },
        { tokenId: "tok-mid", scopes: ["findings:write", "scans:read"], expiresAt: now + 45_000 },
        {
          tokenId: "tok-leaf",
          scopes: ["repo:acme/web:findings:read"],
          expiresAt: now + 30_000,
        },
      ],
      { maxDepth: 4, nowMs: now },
    );

    expect(res.valid).toBe(true);
    expect(res.effectiveScopes).toEqual(["repo:acme/web:findings:read"]);
    expect(res.effectiveExpiresAt).toBe(now + 30_000);
    expect(res.depth).toBe(3);
  });

  it("rejects scope escalation, expiry escalation, cycles, depth overflow, and revoked ancestors", () => {
    const scopeEsc = attenuateScopesStrictChain(
      [
        { tokenId: "t1", scopes: ["findings:read"], expiresAt: now + 60_000 },
        { tokenId: "t2", scopes: ["findings:write"], expiresAt: now + 30_000 },
      ],
      { nowMs: now },
    );
    expect(scopeEsc).toMatchObject({ valid: false, reason: "SCOPE_ESCALATION", failedHopIndex: 1 });

    const expEsc = validateDelegatedChain(
      [
        { tokenId: "t1", scopes: ["findings:read"], expiresAt: now + 30_000 },
        { tokenId: "t2", scopes: ["findings:read"], expiresAt: now + 90_000 },
      ],
      { nowMs: now },
    );
    expect(expEsc).toMatchObject({ valid: false, reason: "EXPIRY_ESCALATION", failedHopIndex: 1 });

    const cycle = validateDelegatedChain(
      [
        { tokenId: "t1", scopes: ["findings:read"], expiresAt: now + 60_000 },
        { tokenId: "t1", scopes: ["findings:read"], expiresAt: now + 50_000 },
      ],
      { nowMs: now },
    );
    expect(cycle).toMatchObject({ valid: false, reason: "CYCLE_DETECTED", failedHopIndex: 1 });

    const depth = validateDelegatedChain(
      [
        { tokenId: "t1", scopes: ["findings:read"], expiresAt: now + 60_000 },
        { tokenId: "t2", scopes: ["findings:read"], expiresAt: now + 50_000 },
        { tokenId: "t3", scopes: ["findings:read"], expiresAt: now + 40_000 },
      ],
      { maxDepth: 2, nowMs: now },
    );
    expect(depth).toMatchObject({ valid: false, reason: "DEPTH_EXCEEDED" });

    const revoked = validateDelegatedChain(
      [
        { tokenId: "t1", scopes: ["findings:read"], expiresAt: now + 60_000 },
        { tokenId: "t2", scopes: ["findings:read"], expiresAt: now + 50_000 },
      ],
      { revokedTokenIds: ["t1"], nowMs: now },
    );
    expect(revoked).toMatchObject({ valid: false, reason: "ANCESTOR_REVOKED", failedHopIndex: 0 });
  });
});
