import { describe, expect, it } from "vitest";
import {
  hasHierarchicalScope,
  hashApiKeySecret,
  parsePrefixedApiKey,
  verifyApiKeyWithScope,
} from "./api-key-scope";
import { authorizeApiKeyAccess } from "./hmacSigner";

describe("Constant-Time API Key Parser & Hierarchical RBAC Scope Evaluator (#2379)", () => {
  const sampleSecret = "AbCdEfGhIjKlMnOpQrStUvWxYz123456";
  const sampleKey = `sf_test_key901_${sampleSecret}`;
  const sampleDigest = hashApiKeySecret(sampleSecret);

  it("parses prefixed sf_live_ and sf_test_ keys and rejects malformed tokens", () => {
    const parsed = parsePrefixedApiKey(sampleKey);
    expect(parsed).toMatchObject({
      environment: "test",
      keyId: "key901",
      secretDigest: sampleDigest,
    });
    expect(parsePrefixedApiKey("invalid-key")).toBeNull();
    expect(parsePrefixedApiKey("sf_live_short_abc")).toBeNull();
  });

  it("evaluates hierarchical RBAC scopes including write->read and wildcards", () => {
    expect(hasHierarchicalScope(["scans:write"], "scans:read")).toBe(true);
    expect(hasHierarchicalScope(["scans:read"], "scans:write")).toBe(false);
    expect(hasHierarchicalScope(["scans:*"], "scans:write")).toBe(true);
    expect(hasHierarchicalScope(["admin:*"], "compliance:export")).toBe(true);
  });

  it("verifies digests in constant time, enforces expiry, and integrates with hmacSigner", () => {
    const ok = authorizeApiKeyAccess(sampleKey, sampleDigest, ["scans:write"], "scans:read");
    expect(ok).toEqual({
      authorized: true,
      keyId: "key901",
      environment: "test",
    });

    expect(
      verifyApiKeyWithScope({
        rawKey: sampleKey,
        expectedDigestHex: "0".repeat(64),
        grantedScopes: ["admin:*"],
        requiredScope: "scans:read",
      }).reason,
    ).toBe("digest_mismatch");

    expect(
      verifyApiKeyWithScope({
        rawKey: sampleKey,
        expectedDigestHex: sampleDigest,
        grantedScopes: ["admin:*"],
        requiredScope: "scans:read",
        expiresAt: "2026-01-01T00:00:00.000Z",
        now: new Date("2026-12-02T00:00:00.000Z"),
      }).reason,
    ).toBe("expired_key");

    expect(
      authorizeApiKeyAccess(sampleKey, sampleDigest, ["scans:read"], "compliance:export").reason,
    ).toBe("insufficient_scope");
  });
});
