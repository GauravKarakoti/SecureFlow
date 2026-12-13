import { describe, expect, it } from "vitest";
import {
  evaluateLeastPrivilegeScopes,
  hashApiKeySecret,
  parseScopeToken,
  verifyApiKeyWithScope,
} from "./api-key-scope";

describe("scope-evaluator (#2764)", () => {
  it("parses hierarchical resource:action tokens", () => {
    expect(parseScopeToken("scans:read")).toEqual({
      raw: "scans:read",
      resource: "scans",
      action: "read",
      isWildcard: false,
    });
    expect(parseScopeToken("admin:*")?.isWildcard).toBe(true);
    expect(parseScopeToken("invalid")).toBeNull();
  });

  it("enforces least-privilege by rejecting wildcards and reporting missing/excess scopes", () => {
    const wildcardDenied = evaluateLeastPrivilegeScopes({
      grantedScopes: ["admin:*"],
      requiredScopes: ["scans:read"],
      allowWildcards: false,
    });
    expect(wildcardDenied.allowed).toBe(false);
    expect(wildcardDenied.overPrivilegedWildcards).toEqual(["admin:*"]);
    expect(wildcardDenied.leastPrivilegeCompliant).toBe(false);

    const exactFit = evaluateLeastPrivilegeScopes({
      grantedScopes: ["scans:write", "findings:read"],
      requiredScopes: ["scans:read", "findings:read"],
    });
    expect(exactFit.allowed).toBe(true);
    expect(exactFit.missingScopes).toEqual([]);
    expect(exactFit.excessScopes).toEqual([]);
    expect(exactFit.leastPrivilegeCompliant).toBe(true);

    const missingAndExcess = evaluateLeastPrivilegeScopes({
      grantedScopes: ["reports:read"],
      requiredScopes: ["scans:write"],
    });
    expect(missingAndExcess.allowed).toBe(false);
    expect(missingAndExcess.missingScopes).toEqual(["scans:write"]);
    expect(missingAndExcess.excessScopes).toEqual(["reports:read"]);

    const secret = "abcdefghijklmnop123456";
    const verified = verifyApiKeyWithScope({
      rawKey: `sf_live_key123_${secret}`,
      expectedDigestHex: hashApiKeySecret(secret),
      grantedScopes: ["admin:*"],
      requiredScope: "scans:read",
      includeAudit: true,
    });
    expect(verified.authorized).toBe(true);
    expect(verified.leastPrivilegeAudit?.overPrivilegedWildcards).toEqual(["admin:*"]);
  });
});
