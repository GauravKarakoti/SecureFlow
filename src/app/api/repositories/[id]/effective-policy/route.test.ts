import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const mocks = vi.hoisted(() => ({
  auth: vi.fn(),
  resolveUserWithOrgRole: vi.fn(),
  getRepositoryEffectivePolicyForUser: vi.fn(),
  updateRepositoryEffectivePolicyOverrides: vi.fn(),
  resetRepositoryPolicyOverrides: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: mocks.auth,
}));

vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: mocks.resolveUserWithOrgRole,
}));

vi.mock("@/lib/actions/org-policy", () => ({
  getRepositoryEffectivePolicyForUser: mocks.getRepositoryEffectivePolicyForUser,
  updateRepositoryEffectivePolicyOverrides: mocks.updateRepositoryEffectivePolicyOverrides,
  resetRepositoryPolicyOverrides: mocks.resetRepositoryPolicyOverrides,
}));

import { DELETE, GET, PUT } from "./route";

describe("/api/repositories/[id]/effective-policy (#3277)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.auth.mockResolvedValue({ user: { id: "user-1", roles: ["ADMIN"] } });
    mocks.resolveUserWithOrgRole.mockResolvedValue({
      id: "user-1",
      organizationRole: "ADMIN",
      roles: ["ADMIN"],
    });
  });

  it("returns effective policy configuration with setting origins on GET", async () => {
    mocks.getRepositoryEffectivePolicyForUser.mockResolvedValueOnce({
      repository: { id: "repo-1", fullName: "acme/web", owner: "acme" },
      effectivePolicy: {
        organizationSlug: "acme",
        settings: { gateBlockOn: { value: "CRITICAL", origin: "organization", isLocked: true } },
      },
    });

    const res = await GET(
      new NextRequest("http://localhost:9002/api/repositories/repo-1/effective-policy"),
      { params: Promise.resolve({ id: "repo-1" }) },
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.effectivePolicy.settings.gateBlockOn.origin).toBe("organization");
  });

  it("returns 409 Conflict with blockedAttempts when overriding locked settings via PUT", async () => {
    mocks.updateRepositoryEffectivePolicyOverrides.mockResolvedValueOnce({
      ok: false,
      status: 409,
      error: "Locked organization setting cannot be overridden.",
      blockedAttempts: [
        {
          target: "setting",
          key: "gateBlockOn",
          label: "PR Block Severity Threshold",
          attemptedValue: "NONE",
          enforcedValue: "CRITICAL",
          enforcedOrigin: "organization",
          message: "Locked organization setting cannot be overridden.",
        },
      ],
    });

    const res = await PUT(
      new NextRequest("http://localhost:9002/api/repositories/repo-1/effective-policy", {
        method: "PUT",
        body: JSON.stringify({ settings: { gateBlockOn: "NONE" } }),
      }),
      { params: Promise.resolve({ id: "repo-1" }) },
    );

    expect(res.status).toBe(409);
    const body = await res.json();
    expect(body.ok).toBe(false);
    expect(body.blockedAttempts).toHaveLength(1);
  });

  it("resets repository overrides on DELETE", async () => {
    mocks.resetRepositoryPolicyOverrides.mockResolvedValueOnce({
      ok: true,
      status: 200,
      effectivePolicy: { organizationSlug: "acme" },
    });

    const res = await DELETE(
      new NextRequest("http://localhost:9002/api/repositories/repo-1/effective-policy", {
        method: "DELETE",
      }),
      { params: Promise.resolve({ id: "repo-1" }) },
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.ok).toBe(true);
  });
});
