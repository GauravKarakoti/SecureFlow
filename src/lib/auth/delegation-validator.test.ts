import { describe, expect, it } from "vitest";
import { validateDelegatedGrant } from "./delegation-validator";
import { issueAttenuatedDelegatedTokenScopes } from "./api-token";

describe("delegation-validator", () => {
  const now = new Date("2026-12-20T00:00:00Z");
  const parentExpiresAt = new Date("2026-12-25T00:00:00Z");

  it("allows valid multi-hop scope narrowing and role attenuation within expiry bounds", () => {
    const res = validateDelegatedGrant({
      parentRole: "ADMIN",
      parentScopes: ["scans:write", "findings:read"],
      parentExpiresAt,
      requestedRole: "TRIAGER",
      requestedScopes: ["repo:org/repo-a:scans:write", "findings:read"],
      requestedExpiresAt: new Date("2026-12-22T00:00:00Z"),
      now,
    });

    expect(res.valid).toBe(true);
    expect(res.effectiveRole).toBe("TRIAGER");
    expect(res.effectiveScopes).toEqual(["repo:org/repo-a:scans:write", "findings:read"]);
    expect(res.rejectionReasons).toEqual([]);
  });

  it("rejects role escalation, scope escalation, and expiry exceeding parent", () => {
    const res = validateDelegatedGrant({
      parentRole: "TRIAGER",
      parentScopes: ["findings:read"],
      parentExpiresAt,
      requestedRole: "OWNER",
      requestedScopes: ["findings:read", "admin:write"],
      requestedExpiresAt: new Date("2026-12-30T00:00:00Z"),
      now,
    });

    expect(res.valid).toBe(false);
    expect(res.rejectionReasons).toContain("ROLE_ESCALATION_DENIED");
    expect(res.rejectionReasons).toContain("SCOPE_ESCALATION_DENIED");
    expect(res.rejectionReasons).toContain("EXPIRY_EXCEEDS_PARENT");
  });

  it("clamps expiry when clampExpiry is true and wires into issueAttenuatedDelegatedTokenScopes", () => {
    const res = issueAttenuatedDelegatedTokenScopes({
      parentRole: "ADMIN",
      parentScopes: ["findings:read"],
      parentExpiresAt,
      requestedRole: "VIEWER",
      requestedScopes: ["findings:read"],
      requestedExpiresAt: new Date("2026-12-30T00:00:00Z"),
      clampExpiry: true,
      now,
    });

    expect(res.valid).toBe(true);
    expect(res.effectiveExpiresAt?.toISOString()).toBe(parentExpiresAt.toISOString());
  });
});
