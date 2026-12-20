import crypto from "node:crypto";
import { NextRequest } from "next/server";
import { describe, it, expect, vi, beforeEach } from "vitest";

const { mockPrisma, mockSignIn, mockWriteAuditLog } = vi.hoisted(() => ({
  mockPrisma: {
    organizationSsoConfig: { findUnique: vi.fn() },
    organizationMember: { upsert: vi.fn(), deleteMany: vi.fn() },
    user: { upsert: vi.fn() },
    role: { upsert: vi.fn() },
    userRole: { deleteMany: vi.fn(), create: vi.fn() },
    auditLog: { findFirst: vi.fn() },
  },
  mockSignIn: vi.fn(),
  mockWriteAuditLog: vi.fn(),
}));

vi.mock("@/lib/prisma", () => ({ default: mockPrisma }));
vi.mock("@/auth", () => ({ signIn: mockSignIn }));
vi.mock("@/lib/audit/audit-chain", () => ({
  writeChainedAuditLog: mockWriteAuditLog,
}));

import { createSignedSamlResponseForTest } from "@/lib/auth/sso";
import { POST } from "./route";

describe("SSO Callback Route (#2834)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockSignIn.mockResolvedValue("/dashboard");
  });

  it("rejects SAML assertions with invalid signatures (401) and records audit log", async () => {
    const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const { publicKey: otherPublicKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
    });

    mockPrisma.organizationSsoConfig.findUnique.mockResolvedValue({
      id: "sso-1",
      organizationSlug: "default",
      enabled: true,
      providerType: "saml",
      displayName: "Okta SAML",
      issuer: "https://idp.okta.com/exk1",
      audience: "https://app.secureflow.test",
      samlCertificatePem: otherPublicKey.export({ type: "spki", format: "pem" }).toString(),
      groupClaimName: "groups",
      groupRoleMappings: [{ group: "sec-admins", role: "ADMIN" }],
      defaultRole: "VIEWER",
      allowGithubFallback: true,
    });

    const xml = createSignedSamlResponseForTest({
      issuer: "https://idp.okta.com/exk1",
      audience: "https://app.secureflow.test",
      email: "user@corp.example.com",
      groups: ["sec-admins"],
      privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    });

    const req = new NextRequest("https://app.secureflow.test/api/auth/sso/callback", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ SAMLResponse: Buffer.from(xml).toString("base64") }),
    });

    const res = await POST(req);
    expect(res.status).toBe(401);
    const body = await res.json();
    expect(body.code).toBe("INVALID_SIGNATURE");
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      mockPrisma,
      expect.objectContaining({
        action: "sso.login.rejected",
        decision: "DENY",
      }),
    );
  });

  it("signs in user with mapped role on valid SAML assertion and logs success", async () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });

    mockPrisma.organizationSsoConfig.findUnique.mockResolvedValue({
      id: "sso-1",
      organizationSlug: "default",
      enabled: true,
      providerType: "saml",
      displayName: "Okta SAML",
      issuer: "https://idp.okta.com/exk1",
      audience: "https://app.secureflow.test",
      samlCertificatePem: publicKey.export({ type: "spki", format: "pem" }).toString(),
      groupClaimName: "groups",
      groupRoleMappings: [{ group: "sec-admins", role: "ADMIN" }],
      defaultRole: "VIEWER",
      allowGithubFallback: true,
    });
    mockPrisma.user.upsert.mockResolvedValueOnce({
      id: "sso-user-1",
      email: "admin@corp.example.com",
      name: "Corp Admin",
    });
    mockPrisma.role.upsert.mockResolvedValueOnce({ id: "r-admin", name: "ADMIN" });

    const xml = createSignedSamlResponseForTest({
      issuer: "https://idp.okta.com/exk1",
      audience: "https://app.secureflow.test",
      email: "admin@corp.example.com",
      name: "Corp Admin",
      groups: ["sec-admins"],
      privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    });

    const req = new NextRequest("https://app.secureflow.test/api/auth/sso/callback", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ SAMLResponse: Buffer.from(xml).toString("base64") }),
    });

    const res = await POST(req);
    expect(res.status).toBe(303);
    expect(mockSignIn).toHaveBeenCalledWith(
      "sso",
      expect.objectContaining({
        redirect: false,
        redirectTo: "/dashboard",
      }),
    );
    expect(mockWriteAuditLog).toHaveBeenCalledWith(
      mockPrisma,
      expect.objectContaining({
        action: "sso.login.success",
        decision: "ALLOW",
        userId: "sso-user-1",
      }),
    );
  });
});
