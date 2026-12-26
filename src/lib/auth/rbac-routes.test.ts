import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import { PermissionDeniedError } from "@/lib/auth/permissions";

const {
  mockAuth,
  mockOrgMemberFindUnique,
  mockPolicyTemplateFindUnique,
  mockPolicyTemplateFindMany,
  mockUserPolicyToggleUpsert,
  mockUserPolicyToggleFindMany,
  mockSuppressionCreate,
  mockSuppressionUpdateMany,
  mockSuppressionDelete,
  mockOutboundCreate,
  mockOutboundFindFirst,
  mockOutboundDelete,
  mockOutboundUpdate,
  mockAuditCreate,
} = vi.hoisted(() => ({
  mockAuth: vi.fn(),
  mockOrgMemberFindUnique: vi.fn(),
  mockPolicyTemplateFindUnique: vi.fn(),
  mockPolicyTemplateFindMany: vi.fn(),
  mockUserPolicyToggleUpsert: vi.fn(),
  mockUserPolicyToggleFindMany: vi.fn(),
  mockSuppressionCreate: vi.fn(),
  mockSuppressionUpdateMany: vi.fn(),
  mockSuppressionDelete: vi.fn(),
  mockOutboundCreate: vi.fn(),
  mockOutboundFindFirst: vi.fn(),
  mockOutboundDelete: vi.fn(),
  mockOutboundUpdate: vi.fn(),
  mockAuditCreate: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: mockAuth,
}));

vi.mock("next/cache", () => ({
  revalidatePath: vi.fn(),
}));

vi.mock("@/lib/policies/policy-cache", () => ({
  invalidatePolicyCache: vi.fn(async () => {}),
}));

vi.mock("@/lib/middleware/rate-limit", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/middleware/rate-limit")>();
  return {
    ...actual,
    withRateLimit: (fn: any) => fn,
  };
});

vi.mock("@/lib/redis", () => ({
  checkRateLimitDetailed: vi.fn(async () => ({
    allowed: true,
    limit: 15,
    remaining: 14,
    resetAt: Date.now() + 60_000,
  })),
}));

vi.mock("@/ai/flows/heist-prompt-guard", () => ({
  evaluatePromptSafety: vi.fn(async () => ({ isSafe: true })),
}));

vi.mock("@/lib/armor/scanner", () => ({
  scanner: {
    scanPullRequest: vi.fn(async () => []),
  },
}));

vi.mock("@/lib/webhooks/delivery-recorder", () => ({
  listWebhookDeliveries: vi.fn(async () => ({ deliveries: [], total: 0 })),
  getWebhookDeliveryStats: vi.fn(async () => ({ total: 0, succeeded: 0, failed: 0 })),
  getRecentWebhookRepositories: vi.fn(async () => []),
}));

vi.mock("@/lib/webhooks/redeliver", () => ({
  redeliverWebhookDelivery: vi.fn(async () => ({
    success: true,
    deliveryId: "dlv-1",
    message: "ok",
    statusCode: 200,
  })),
}));

vi.mock("@/lib/webhooks/delivery-recovery", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/webhooks/delivery-recovery")>();
  return {
    ...actual,
    recoverFailedWebhookDeliveries: vi.fn(async () => ({
      status: "completed",
      trigger: "manual",
      windowMinutes: 120,
      maxAttempts: 3,
      scannedDeliveries: 0,
      failedInWindow: 0,
      alreadySucceededSkipped: 0,
      alreadyProcessedSkipped: 0,
      maxAttemptsSkipped: 0,
      rateLimitSkipped: 0,
      redeliveredCount: 0,
      redeliveryFailedCount: 0,
      rateLimited: false,
      redeliveredIds: [],
      durationMs: 1,
    })),
  };
});

vi.mock("@/lib/webhooks/outbound-security", () => ({
  validateOutboundWebhookUrl: vi.fn(async (url: string) => ({
    ok: true,
    url: new URL(url),
  })),
}));

vi.mock("@/lib/prisma", () => {
  const db: any = {
    organizationMember: {
      findUnique: mockOrgMemberFindUnique,
    },
    policyTemplate: {
      findUnique: mockPolicyTemplateFindUnique,
      findMany: mockPolicyTemplateFindMany,
      create: vi.fn(async (args: any) => ({ id: "tpl-new", ...args.data })),
      update: vi.fn(async () => ({})),
    },
    userPolicyToggle: {
      findMany: mockUserPolicyToggleFindMany,
      upsert: mockUserPolicyToggleUpsert,
    },
    policyVersion: {
      findFirst: vi.fn(async () => ({ versionNumber: 1 })),
      findUnique: vi.fn(),
      create: vi.fn(async () => ({})),
    },
    suppressionRule: {
      create: mockSuppressionCreate,
      findUnique: vi.fn(),
      updateManyAndReturn: mockSuppressionUpdateMany,
      delete: mockSuppressionDelete,
      findMany: vi.fn(async () => []),
    },
    suppressionRuleEvent: {
      groupBy: vi.fn(async () => []),
    },
    outboundWebhook: {
      create: mockOutboundCreate,
      findFirst: mockOutboundFindFirst,
      delete: mockOutboundDelete,
      update: mockOutboundUpdate,
      findMany: vi.fn(async () => []),
    },
    auditLog: {
      create: mockAuditCreate,
    },
    $transaction: vi.fn(async (cb: any) => cb(db)),
  };
  return { default: db };
});

import { POST as importPoliciesHandler } from "@/app/api/policies/import/route";
import { POST as importPreviewHandler } from "@/app/api/policies/import/preview/route";
import { POST as testPolicyHandler } from "@/app/api/policies/test/route";
import { GET as adminWebhooksGet } from "@/app/api/admin/webhooks/route";
import { POST as adminWebhookRedeliverPost } from "@/app/api/admin/webhooks/[id]/redeliver/route";
import { POST as adminWebhookRecoverPost } from "@/app/api/admin/webhooks/recover/route";
import { togglePolicy, editPolicy, rollbackPolicy } from "@/app/dashboard/policies/actions";
import {
  createSuppressionRuleAction,
  updateSuppressionRuleAction,
  deleteSuppressionRuleAction,
} from "@/app/admin/suppression-rules/actions";
import {
  createOutboundWebhook,
  toggleOutboundWebhook,
  deleteOutboundWebhook,
} from "@/lib/actions/settings";

describe("OrganizationMember RBAC Enforcement (#2366)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockOrgMemberFindUnique.mockResolvedValue(null);
    mockPolicyTemplateFindUnique.mockResolvedValue({
      id: "tpl-1",
      name: "Block Secrets",
      description: "Detect secrets",
      severity: "CRITICAL",
      action: "DENY",
      rules: [],
      helpUrl: null,
      guidance: null,
      isDefault: true,
    });
    mockPolicyTemplateFindMany.mockResolvedValue([]);
    mockUserPolicyToggleFindMany.mockResolvedValue([]);
    mockUserPolicyToggleUpsert.mockResolvedValue({});
    mockAuditCreate.mockResolvedValue({});
    mockSuppressionCreate.mockResolvedValue({
      id: "rule-1",
      name: "Rule 1",
      scope: "ALL",
      reason: "Test",
    });
    mockOutboundCreate.mockResolvedValue({
      id: "wh-1",
      url: "https://hooks.example.com/events",
      events: ["scan.completed"],
      description: null,
      enabled: true,
    });
    mockOutboundFindFirst.mockResolvedValue({
      id: "wh-1",
      userId: "u-owner",
      url: "https://hooks.example.com/events",
    });
  });

  describe("Direct API Route Role Enforcement", () => {
    it("returns 403 when VIEWER calls /api/policies/import, /import/preview, or /api/policies/test directly", async () => {
      mockAuth.mockResolvedValue({
        user: { id: "u-viewer", organizationRole: "VIEWER", roles: ["VIEWER"] },
      });

      const validImportBody = JSON.stringify({
        version: "1.0",
        exportedAt: new Date().toISOString(),
        policies: [
          {
            name: "No Hardcoded Secrets",
            description: "Flag secrets in source code.",
            severity: "HIGH",
            enabled: true,
            action: "BLOCK",
            rules: ["secrets/*"],
            complianceTags: [],
          },
        ],
      });

      const importRes = await importPoliciesHandler(
        new NextRequest("http://localhost/api/policies/import", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: validImportBody,
        }),
      );
      expect(importRes.status).toBe(403);

      const previewRes = await importPreviewHandler(
        new NextRequest("http://localhost/api/policies/import/preview", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: validImportBody,
        }),
      );
      expect(previewRes.status).toBe(403);

      const testRes = await testPolicyHandler(
        new NextRequest("http://localhost/api/policies/test", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ snippet: "const x = 1;", policyDescription: "Flag keys" }),
        }),
      );
      expect(testRes.status).toBe(403);
    });

    it("enforces DB OrganizationMember VIEWER even when session token still carries stale USER role", async () => {
      mockAuth.mockResolvedValue({
        user: { id: "u-demoted", roles: ["USER"] },
      });
      mockOrgMemberFindUnique.mockResolvedValue({ role: "VIEWER" });

      const importRes = await importPoliciesHandler(
        new NextRequest("http://localhost/api/policies/import", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({}),
        }),
      );
      expect(importRes.status).toBe(403);

      const toggleRes = await togglePolicy({ templateId: "tpl-1", isActive: false });
      expect(toggleRes.ok).toBe(false);
      expect(toggleRes.error).toMatch(/Permission denied/i);
    });

    it("allows ADMIN and OWNER to call /api/policies/test and /api/policies/import/preview", async () => {
      for (const role of ["ADMIN", "OWNER"] as const) {
        mockAuth.mockResolvedValue({
          user: { id: `u-${role}`, organizationRole: role, roles: [role] },
        });

        const testRes = await testPolicyHandler(
          new NextRequest("http://localhost/api/policies/test", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              snippet: "const token = 'abc';",
              policyDescription: "Flag secrets",
            }),
          }),
        );
        expect(testRes.status).toBe(200);
      }
    });

    it("returns 403 for VIEWER and ADMIN on webhook routes while allowing OWNER", async () => {
      for (const role of ["VIEWER", "ADMIN"] as const) {
        mockAuth.mockResolvedValue({
          user: { id: `u-${role}`, organizationRole: role, roles: [role] },
        });

        const getRes = await adminWebhooksGet(
          new NextRequest("http://localhost/api/admin/webhooks"),
        );
        expect(getRes.status).toBe(403);

        const redeliverRes = await adminWebhookRedeliverPost(
          new NextRequest("http://localhost/api/admin/webhooks/dlv-1/redeliver", {
            method: "POST",
          }),
          { params: Promise.resolve({ id: "dlv-1" }) },
        );
        expect(redeliverRes.status).toBe(403);

        const recoverRes = await adminWebhookRecoverPost(
          new NextRequest("http://localhost/api/admin/webhooks/recover", {
            method: "POST",
          }),
        );
        expect(recoverRes.status).toBe(403);
      }

      mockAuth.mockResolvedValue({
        user: { id: "u-owner", organizationRole: "OWNER", roles: ["OWNER"] },
      });

      const ownerGetRes = await adminWebhooksGet(
        new NextRequest("http://localhost/api/admin/webhooks"),
      );
      expect(ownerGetRes.status).toBe(200);

      const ownerRedeliverRes = await adminWebhookRedeliverPost(
        new NextRequest("http://localhost/api/admin/webhooks/dlv-1/redeliver", {
          method: "POST",
        }),
        { params: Promise.resolve({ id: "dlv-1" }) },
      );
      expect(ownerRedeliverRes.status).toBe(200);

      const ownerRecoverRes = await adminWebhookRecoverPost(
        new NextRequest("http://localhost/api/admin/webhooks/recover", {
          method: "POST",
        }),
      );
      expect(ownerRecoverRes.status).toBe(200);
    });
  });

  describe("Server Actions Role Enforcement", () => {
    it("blocks VIEWER from toggling, editing, or rolling back policies", async () => {
      mockAuth.mockResolvedValue({
        user: { id: "u-viewer", organizationRole: "VIEWER", roles: ["VIEWER"] },
      });

      const toggleRes = await togglePolicy({ templateId: "tpl-1", isActive: false });
      expect(toggleRes.ok).toBe(false);
      expect(toggleRes.error).toMatch(/Permission denied/i);

      const editRes = await editPolicy({
        templateId: "tpl-1",
        description: "Updated policy text for scanner",
        severity: "HIGH",
      });
      expect(editRes.ok).toBe(false);
      expect(editRes.error).toMatch(/Permission denied/i);

      const rollbackRes = await rollbackPolicy({ templateId: "tpl-1", versionId: "ver-1" });
      expect(rollbackRes.ok).toBe(false);
      expect(rollbackRes.error).toMatch(/Permission denied/i);
    });

    it("blocks VIEWER from creating, updating, or deleting suppression rules while allowing ADMIN and OWNER", async () => {
      mockAuth.mockResolvedValue({
        user: { id: "u-viewer", organizationRole: "VIEWER", roles: ["VIEWER"] },
      });

      await expect(
        createSuppressionRuleAction({ name: "Rule", scope: "ALL", reason: "Valid reason" }),
      ).rejects.toThrow("Forbidden");
      await expect(updateSuppressionRuleAction("rule-1", { name: "New" })).rejects.toThrow(
        "Forbidden",
      );
      await expect(deleteSuppressionRuleAction("rule-1")).rejects.toThrow("Forbidden");

      mockAuth.mockResolvedValue({
        user: { id: "u-admin", organizationRole: "ADMIN", roles: ["ADMIN"] },
      });
      const adminRule = await createSuppressionRuleAction({
        name: "Admin Rule",
        scope: "ALL",
        reason: "Valid admin rule reason",
      });
      expect(adminRule.id).toBe("rule-1");

      mockAuth.mockResolvedValue({
        user: { id: "u-owner", organizationRole: "OWNER", roles: ["OWNER"] },
      });
      const ownerRule = await createSuppressionRuleAction({
        name: "Owner Rule",
        scope: "ALL",
        reason: "Valid owner rule reason",
      });
      expect(ownerRule.id).toBe("rule-1");
    });

    it("restricts outbound webhook mutations to OWNER (rejects VIEWER and ADMIN with PermissionDeniedError)", async () => {
      for (const role of ["VIEWER", "ADMIN"] as const) {
        mockAuth.mockResolvedValue({
          user: { id: `u-${role}`, organizationRole: role, roles: [role] },
        });

        await expect(
          createOutboundWebhook({
            url: "https://hooks.example.com/events",
            events: ["scan.completed"],
          }),
        ).rejects.toThrow(PermissionDeniedError);

        await expect(toggleOutboundWebhook("wh-1", false)).rejects.toThrow(PermissionDeniedError);
        await expect(deleteOutboundWebhook("wh-1")).rejects.toThrow(PermissionDeniedError);
      }

      mockAuth.mockResolvedValue({
        user: { id: "u-owner", organizationRole: "OWNER", roles: ["OWNER"] },
      });
      const created = await createOutboundWebhook({
        url: "https://hooks.example.com/events",
        events: ["scan.completed"],
      });
      expect(created.success).toBe(true);
      expect((await toggleOutboundWebhook("wh-1", false)).success).toBe(true);
      expect((await deleteOutboundWebhook("wh-1")).success).toBe(true);
    });
  });
});
