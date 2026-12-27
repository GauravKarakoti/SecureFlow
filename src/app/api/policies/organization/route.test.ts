import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const mocks = vi.hoisted(() => ({
  auth: vi.fn(),
  resolveUserWithOrgRole: vi.fn(),
  getOrganizationPolicySet: vi.fn(),
  upsertOrganizationPolicySet: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: mocks.auth,
}));

vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: mocks.resolveUserWithOrgRole,
}));

vi.mock("@/lib/actions/org-policy", () => ({
  getOrganizationPolicySet: mocks.getOrganizationPolicySet,
  upsertOrganizationPolicySet: mocks.upsertOrganizationPolicySet,
}));

import { GET, PUT } from "./route";

describe("/api/policies/organization (#3277)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.auth.mockResolvedValue({ user: { id: "user-1", roles: ["ADMIN"] } });
    mocks.resolveUserWithOrgRole.mockResolvedValue({
      id: "user-1",
      organizationRole: "ADMIN",
      roles: ["ADMIN"],
    });
  });

  it("returns 401 when unauthenticated", async () => {
    mocks.auth.mockResolvedValueOnce(null);
    const res = await GET(new NextRequest("http://localhost:9002/api/policies/organization"));
    expect(res.status).toBe(401);
  });

  it("returns organization policy set on GET", async () => {
    mocks.getOrganizationPolicySet.mockResolvedValueOnce({
      id: "org-1",
      organizationSlug: "default",
      lockedSettings: ["gateBlockOn"],
    });

    const res = await GET(new NextRequest("http://localhost:9002/api/policies/organization"));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.lockedSettings).toEqual(["gateBlockOn"]);
  });

  it("rejects VIEWER users from updating organization policy set on PUT", async () => {
    mocks.resolveUserWithOrgRole.mockResolvedValueOnce({
      id: "viewer-1",
      organizationRole: "VIEWER",
      roles: ["VIEWER"],
    });

    const res = await PUT(
      new NextRequest("http://localhost:9002/api/policies/organization", {
        method: "PUT",
        body: JSON.stringify({ gateBlockOn: "HIGH" }),
      }),
    );
    expect(res.status).toBe(403);
  });

  it("updates organization policy set for ADMIN users", async () => {
    mocks.upsertOrganizationPolicySet.mockResolvedValueOnce({
      ok: true,
      policySet: { id: "org-1", gateBlockOn: "HIGH", lockedSettings: ["gateBlockOn"] },
    });

    const res = await PUT(
      new NextRequest("http://localhost:9002/api/policies/organization", {
        method: "PUT",
        body: JSON.stringify({ gateBlockOn: "HIGH", lockedSettings: ["gateBlockOn"] }),
      }),
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.ok).toBe(true);
    expect(body.policySet.gateBlockOn).toBe("HIGH");
  });
});
