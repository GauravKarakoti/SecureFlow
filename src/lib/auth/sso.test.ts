import crypto from "node:crypto";
import { describe, it, expect, vi, beforeEach } from "vitest";

const { mockPrisma, mockWriteAuditLog } = vi.hoisted(() => ({
  mockPrisma: {
    organizationSsoConfig: {
      findUnique: vi.fn(),
      upsert: vi.fn(),
      updateMany: vi.fn(),
    },
    organizationMember: {
      upsert: vi.fn(),
      deleteMany: vi.fn(),
    },
    user: {
      upsert: vi.fn(),
    },
    role: {
      upsert: vi.fn(),
    },
    userRole: {
      deleteMany: vi.fn(),
      create: vi.fn(),
    },
    auditLog: {
      findFirst: vi.fn(),
    },
  },
  mockWriteAuditLog: vi.fn(),
}));

vi.mock("@/lib/prisma", () => ({ default: mockPrisma }));
vi.mock("@/lib/audit/audit-chain", () => ({
  writeChainedAuditLog: mockWriteAuditLog,
}));

import {
  completeSsoLogin,
  consumeSsoLoginTicket,
  createSignedSamlResponseForTest,
  createSsoLoginTicket,
  decryptSsoSecret,
  encryptSsoSecret,
  getPublicSsoAvailability,
  resolveRoleFromIdpGroups,
  testSsoConnection,
  verifyOidcIdToken,
  verifySamlAssertion,
} from "./sso";

function signJwtRs256(
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject,
  kid = "test-kid-1",
): string {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid })).toString(
    "base64url",
  );
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signingInput = `${header}.${body}`;
  const sig = crypto.sign("sha256", Buffer.from(signingInput), privateKey).toString("base64url");
  return `${signingInput}.${sig}`;
}

describe("Enterprise SSO (SAML 2.0 & OIDC) (#2834)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe("Disabled by default & encryption", () => {
    it("reports SSO as disabled with GitHub fallback enabled when no org SSO config exists", async () => {
      mockPrisma.organizationSsoConfig.findUnique.mockResolvedValueOnce(null);
      const status = await getPublicSsoAvailability("default");
      expect(status.enabled).toBe(false);
      expect(status.allowGithubFallback).toBe(true);
    });

    it("encrypts and decrypts OIDC client secrets with AES-256-GCM", () => {
      const enc = encryptSsoSecret("super-secret-oidc-value");
      expect(enc.startsWith("enc:v1:aes-256-gcm:")).toBe(true);
      expect(enc).not.toContain("super-secret-oidc-value");
      expect(decryptSsoSecret(enc)).toBe("super-secret-oidc-value");
    });
  });

  describe("IdP group-to-role mapping", () => {
    it("resolves highest-privilege mapped role and falls back to defaultRole when unmatched", () => {
      const mappings = [
        { group: "eng-viewers", role: "VIEWER" as const },
        { group: "sec-triagers", role: "TRIAGER" as const },
        { group: "security-admins", role: "ADMIN" as const },
      ];

      expect(
        resolveRoleFromIdpGroups(["eng-viewers", "security-admins"], mappings, "VIEWER"),
      ).toEqual({
        role: "ADMIN",
        matchedGroups: ["eng-viewers", "security-admins"],
      });

      expect(resolveRoleFromIdpGroups(["unknown-group"], mappings, "VIEWER")).toEqual({
        role: "VIEWER",
        matchedGroups: [],
      });
    });
  });

  describe("SAML 2.0 verification", () => {
    it("verifies valid RSA-SHA256 signed SAML assertions and rejects invalid signatures and wrong audience", () => {
      const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
      const { publicKey: wrongPublicKey } = crypto.generateKeyPairSync("rsa", {
        modulusLength: 2048,
      });
      const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
      const wrongPubPem = wrongPublicKey.export({ type: "spki", format: "pem" }).toString();

      const xml = createSignedSamlResponseForTest({
        issuer: "https://idp.okta.com/exk123",
        audience: "https://app.secureflow.example.com",
        email: "alice@corp.example.com",
        name: "Alice Admin",
        groups: ["security-admins"],
        privateKeyPem,
      });

      const valid = verifySamlAssertion({
        samlResponse: Buffer.from(xml, "utf8").toString("base64"),
        certificatePem: publicKeyPem,
        expectedIssuer: "https://idp.okta.com/exk123",
        expectedAudience: "https://app.secureflow.example.com",
      });
      expect(valid.ok).toBe(true);
      expect(valid.identity?.email).toBe("alice@corp.example.com");
      expect(valid.identity?.groups).toEqual(["security-admins"]);

      // Invalid signature (wrong certificate)
      const badSig = verifySamlAssertion({
        samlResponse: xml,
        certificatePem: wrongPubPem,
        expectedIssuer: "https://idp.okta.com/exk123",
        expectedAudience: "https://app.secureflow.example.com",
      });
      expect(badSig.ok).toBe(false);
      expect(badSig.errorCode).toBe("INVALID_SIGNATURE");

      // Tampered assertion (email altered after signing)
      const tampered = xml.replace("alice@corp.example.com", "evil@corp.example.com");
      const tamperedRes = verifySamlAssertion({
        samlResponse: tampered,
        certificatePem: publicKeyPem,
        expectedIssuer: "https://idp.okta.com/exk123",
        expectedAudience: "https://app.secureflow.example.com",
      });
      expect(tamperedRes.ok).toBe(false);
      expect(tamperedRes.errorCode).toBe("INVALID_SIGNATURE");

      // Wrong audience
      const wrongAud = verifySamlAssertion({
        samlResponse: xml,
        certificatePem: publicKeyPem,
        expectedIssuer: "https://idp.okta.com/exk123",
        expectedAudience: "https://other-app.example.com",
      });
      expect(wrongAud.ok).toBe(false);
      expect(wrongAud.errorCode).toBe("WRONG_AUDIENCE");
    });
  });

  describe("OIDC ID token verification", () => {
    it("verifies RS256 JWKS tokens and rejects bad signatures and wrong audience", () => {
      const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
      const jwk = { ...(publicKey.export({ format: "jwk" }) as any), kid: "entra-key-1" };
      const nowSec = Math.floor(Date.now() / 1000);

      const idToken = signJwtRs256(
        {
          iss: "https://login.microsoftonline.com/tenant-1/v2.0",
          aud: "client-app-123",
          sub: "oid-999",
          email: "bob@corp.example.com",
          name: "Bob Triager",
          groups: ["sec-triagers"],
          nonce: "nonce-xyz",
          exp: nowSec + 3600,
        },
        privateKey,
        "entra-key-1",
      );

      const ok = verifyOidcIdToken({
        idToken,
        expectedIssuer: "https://login.microsoftonline.com/tenant-1/v2.0",
        expectedAudience: "client-app-123",
        expectedNonce: "nonce-xyz",
        jwksKeys: [jwk],
        nowSeconds: nowSec,
      });
      expect(ok.ok).toBe(true);
      expect(ok.identity?.email).toBe("bob@corp.example.com");
      expect(ok.identity?.groups).toEqual(["sec-triagers"]);

      const badAud = verifyOidcIdToken({
        idToken,
        expectedIssuer: "https://login.microsoftonline.com/tenant-1/v2.0",
        expectedAudience: "wrong-client-id",
        jwksKeys: [jwk],
        nowSeconds: nowSec,
      });
      expect(badAud.ok).toBe(false);
      expect(badAud.errorCode).toBe("WRONG_AUDIENCE");

      const parts = idToken.split(".");
      const badSigToken = `${parts[0]}.${parts[1]}.tampered_sig`;
      const badSig = verifyOidcIdToken({
        idToken: badSigToken,
        expectedIssuer: "https://login.microsoftonline.com/tenant-1/v2.0",
        expectedAudience: "client-app-123",
        jwksKeys: [jwk],
        nowSeconds: nowSec,
      });
      expect(badSig.ok).toBe(false);
      expect(badSig.errorCode).toBe("INVALID_SIGNATURE");
    });
  });

  describe("Role sync, audit logging, connection tests, and single-use tickets", () => {
    it("provisions SSO user with mapped role and records audit log entries on success and rejection", async () => {
      mockPrisma.organizationSsoConfig.findUnique.mockResolvedValue({
        id: "sso-1",
        organizationSlug: "default",
        enabled: true,
        providerType: "oidc",
        displayName: "Okta",
        issuer: "https://corp.okta.com/oauth2/default",
        groupClaimName: "groups",
        groupRoleMappings: [{ group: "sec-admins", role: "ADMIN" }],
        defaultRole: "VIEWER",
        allowGithubFallback: true,
      });
      mockPrisma.user.upsert.mockResolvedValue({
        id: "user-sso-1",
        email: "alice@corp.example.com",
        name: "Alice",
      });
      mockPrisma.role.upsert.mockResolvedValue({ id: "role-admin", name: "ADMIN" });

      const okRes = await completeSsoLogin({
        organizationSlug: "default",
        verification: {
          ok: true,
          identity: {
            email: "alice@corp.example.com",
            name: "Alice",
            externalId: "sub-1",
            groups: ["sec-admins"],
            issuer: "https://corp.okta.com/oauth2/default",
            audience: "client-1",
          },
        },
      });

      expect(okRes.ok).toBe(true);
      if (okRes.ok) {
        expect(okRes.user.role).toBe("ADMIN");
      }
      expect(mockPrisma.organizationMember.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          create: expect.objectContaining({ role: "ADMIN" }),
          update: expect.objectContaining({ role: "ADMIN" }),
        }),
      );
      expect(mockWriteAuditLog).toHaveBeenCalledWith(
        mockPrisma,
        expect.objectContaining({
          action: "sso.login.success",
          decision: "ALLOW",
          userId: "user-sso-1",
        }),
      );

      // Rejected assertion gets logged cleanly
      const failRes = await completeSsoLogin({
        organizationSlug: "default",
        verification: {
          ok: false,
          errorCode: "INVALID_SIGNATURE",
          errorMessage: "Bad assertion signature",
        },
      });
      expect(failRes.ok).toBe(false);
      expect(mockWriteAuditLog).toHaveBeenCalledWith(
        mockPrisma,
        expect.objectContaining({
          action: "sso.login.rejected",
          decision: "DENY",
          metadata: expect.objectContaining({ reasonCode: "INVALID_SIGNATURE" }),
        }),
      );
    });

    it("creates single-use HMAC SSO login tickets that cannot be replayed", () => {
      const ticket = createSsoLoginTicket({
        id: "u1",
        email: "u1@corp.example.com",
        name: "User One",
        role: "TRIAGER",
      });
      const first = consumeSsoLoginTicket(ticket);
      expect(first?.id).toBe("u1");
      expect(first?.role).toBe("TRIAGER");
      expect(consumeSsoLoginTicket(ticket)).toBeNull();
    });

    it("tests OIDC discovery connections via fetch", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            issuer: "https://corp.okta.com/oauth2/default",
            authorization_endpoint: "https://corp.okta.com/oauth2/default/v1/authorize",
            jwks_uri: "https://corp.okta.com/oauth2/default/v1/keys",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

      const res = await testSsoConnection(
        {
          enabled: true,
          providerType: "oidc",
          displayName: "Okta",
          issuer: "https://corp.okta.com/oauth2/default",
          clientId: "cid-1",
        },
        "admin-1",
      );

      expect(res.ok).toBe(true);
      expect(res.message).toContain("Verified OIDC discovery");
      fetchSpy.mockRestore();
    });

    it("rejects obfuscated or internal SSRF OIDC issuer URLs", async () => {
      for (const badIssuer of [
        "https://169.254.169.254/latest",
        "https://0x7f000001/oauth2",
        "https://idp.internal/oauth2",
      ]) {
        const res = await testSsoConnection(
          {
            enabled: true,
            providerType: "oidc",
            displayName: "Bad",
            issuer: badIssuer,
            clientId: "cid-1",
          },
          "admin-1",
        );
        expect(res.ok).toBe(false);
      }
    });
  });
});
