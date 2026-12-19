import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";

const mocks = vi.hoisted(() => ({
  auth: vi.fn(),
  resolveUserWithOrgRole: vi.fn(),
  getOrganizationSsoConfig: vi.fn(),
  upsertOrganizationSsoConfig: vi.fn(),
  testSavedSsoConnection: vi.fn(),
}));

vi.mock("@/auth", () => ({ auth: mocks.auth }));
vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: mocks.resolveUserWithOrgRole,
}));
vi.mock("@/lib/auth/sso", () => ({
  getOrganizationSsoConfig: mocks.getOrganizationSsoConfig,
  upsertOrganizationSsoConfig: mocks.upsertOrganizationSsoConfig,
  testSavedSsoConnection: mocks.testSavedSsoConnection,
}));

import { GET, PUT, POST } from "./route";

describe("/api/settings/sso route (#2834)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("rejects unauthenticated requests across GET, PUT, and POST", async () => {
    mocks.auth.mockResolvedValue(null);

    expect((await GET(new NextRequest("http://localhost/api/settings/sso"))).status).toBe(401);
    expect(
      (
        await PUT(
          new NextRequest("http://localhost/api/settings/sso", {
            method: "PUT",
            body: JSON.stringify({}),
          }),
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await POST(
          new NextRequest("http://localhost/api/settings/sso", {
            method: "POST",
            body: JSON.stringify({}),
          }),
        )
      ).status,
    ).toBe(401);
  });

  it("loads, updates, and tests persisted organization SSO config", async () => {
    mocks.auth.mockResolvedValue({ user: { id: "admin-1", role: "ADMIN" } });
    mocks.resolveUserWithOrgRole.mockResolvedValue({
      id: "admin-1",
      role: "ADMIN",
      roles: ["ADMIN"],
    });

    const sampleConfig = {
      organizationSlug: "default",
      enabled: true,
      providerType: "oidc",
      displayName: "Okta",
      issuer: "https://corp.okta.com/oauth2/default",
    };

    mocks.getOrganizationSsoConfig.mockResolvedValueOnce(sampleConfig);
    const getRes = await GET(new NextRequest("http://localhost/api/settings/sso?org=default"));
    expect(getRes.status).toBe(200);
    expect(await getRes.json()).toEqual({ config: sampleConfig });

    mocks.upsertOrganizationSsoConfig.mockResolvedValueOnce(sampleConfig);
    const putRes = await PUT(
      new NextRequest("http://localhost/api/settings/sso", {
        method: "PUT",
        body: JSON.stringify(sampleConfig),
      }),
    );
    expect(putRes.status).toBe(200);
    expect(await putRes.json()).toEqual({ ok: true, config: sampleConfig });

    mocks.testSavedSsoConnection.mockResolvedValueOnce({
      ok: true,
      message: "Verified OIDC discovery.",
    });
    const postRes = await POST(
      new NextRequest("http://localhost/api/settings/sso", {
        method: "POST",
        body: JSON.stringify({ organizationSlug: "default" }),
      }),
    );
    expect(postRes.status).toBe(200);
    expect(mocks.testSavedSsoConnection).toHaveBeenCalledWith("default", "admin-1");
    expect(await postRes.json()).toEqual({
      ok: true,
      message: "Verified OIDC discovery.",
    });
  });
});
