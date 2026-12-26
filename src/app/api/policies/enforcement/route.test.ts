import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const authMock = vi.hoisted(() => vi.fn());
const findUniqueTemplateMock = vi.hoisted(() => vi.fn());
const findUniqueToggleMock = vi.hoisted(() => vi.fn());
const upsertToggleMock = vi.hoisted(() => vi.fn());
const createAuditMock = vi.hoisted(() => vi.fn());
const invalidateCacheMock = vi.hoisted(() => vi.fn());

vi.mock("@/lib/auth/api-token", () => ({
  authenticateUserOrToken: authMock,
}));

vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: vi.fn(async (u: unknown) => u),
}));

vi.mock("@/lib/auth/permissions", () => ({
  can: vi.fn(() => true),
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  TIERS: { STANDARD: { limit: 120, windowSeconds: 60 } },
  withRateLimit: (handler: unknown) => handler,
}));

vi.mock("@/lib/policies/policy-cache", () => ({
  invalidatePolicyCache: invalidateCacheMock,
}));

vi.mock("@/lib/prisma", () => {
  const db: any = {
    $transaction: vi.fn(async (cb: any) => cb(db)),
    policyTemplate: { findUnique: findUniqueTemplateMock },
    userPolicyToggle: {
      findUnique: findUniqueToggleMock,
      upsert: upsertToggleMock,
    },
    auditLog: { create: createAuditMock },
  };
  return { default: db };
});

import { POST } from "./route";

describe("POST /api/policies/enforcement (#3201)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authMock.mockResolvedValue({
      ok: true,
      userId: "user-1",
      user: { id: "user-1", role: "OWNER" },
    });
    findUniqueTemplateMock.mockResolvedValue({
      id: "tpl-1",
      name: "Strict SSRF",
      description: "Detect SSRF",
      severity: "CRITICAL",
      action: "DENY",
      enforcementMode: "SHADOW",
      rules: [],
      isDefault: true,
      helpUrl: null,
      guidance: null,
    });
    findUniqueToggleMock.mockResolvedValue({ isActive: true, enforcementMode: "SHADOW" });
    upsertToggleMock.mockResolvedValue({});
    createAuditMock.mockResolvedValue({});
    invalidateCacheMock.mockResolvedValue(undefined);
  });

  it("returns 401 when unauthenticated", async () => {
    authMock.mockResolvedValueOnce({ ok: false, status: 401, message: "Unauthorized" });
    const req = new NextRequest("http://localhost:3000/api/policies/enforcement", {
      method: "POST",
      body: JSON.stringify({ templateId: "tpl-1", enforcementMode: "ENFORCE" }),
    });
    const res = await POST(req);
    expect(res.status).toBe(401);
  });

  it("switches a shadow policy to enforce in one action and writes Vault Logs", async () => {
    const req = new NextRequest("http://localhost:3000/api/policies/enforcement", {
      method: "POST",
      body: JSON.stringify({ templateId: "tpl-1", enforcementMode: "ENFORCE" }),
    });
    const res = await POST(req);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toEqual({
      ok: true,
      templateId: "tpl-1",
      enforcementMode: "ENFORCE",
      previousMode: "SHADOW",
    });

    expect(upsertToggleMock).toHaveBeenCalledWith(
      expect.objectContaining({
        update: { enforcementMode: "ENFORCE" },
      }),
    );
    expect(createAuditMock).toHaveBeenCalledWith({
      data: expect.objectContaining({
        userId: "user-1",
        action: "POLICY_ENFORCEMENT_MODE",
        resource: "policy:Strict SSRF",
        decision: "ENFORCED",
        metadata: expect.objectContaining({
          previousMode: "SHADOW",
          newMode: "ENFORCE",
          switchedToEnforce: true,
        }),
      }),
    });
    expect(invalidateCacheMock).toHaveBeenCalledWith("user-1");
  });
});
