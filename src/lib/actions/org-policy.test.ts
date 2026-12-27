import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  auth: vi.fn(),
  resolveUserWithOrgRole: vi.fn(),
  invalidatePolicyCache: vi.fn(),
  revalidatePath: vi.fn(),
  orgPolicyFindFirst: vi.fn(),
  orgPolicyUpsert: vi.fn(),
  orgRuleUpsert: vi.fn(),
  repoFindFirst: vi.fn(),
  repoUpdate: vi.fn(),
  repoOverrideFindUnique: vi.fn(),
  repoOverrideUpsert: vi.fn(),
  repoOverrideDeleteMany: vi.fn(),
  repoRuleFindMany: vi.fn(),
  repoRuleUpsert: vi.fn(),
  repoRuleDeleteMany: vi.fn(),
  policyTemplateFindMany: vi.fn(),
  auditLogCreate: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: mocks.auth,
}));

vi.mock("next/cache", () => ({
  revalidatePath: mocks.revalidatePath,
}));

vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: mocks.resolveUserWithOrgRole,
}));

vi.mock("@/lib/policies/policy-cache", () => ({
  invalidatePolicyCache: mocks.invalidatePolicyCache,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    organizationPolicySet: {
      findFirst: mocks.orgPolicyFindFirst,
      upsert: mocks.orgPolicyUpsert,
    },
    organizationPolicyRule: {
      upsert: mocks.orgRuleUpsert,
    },
    repository: {
      findFirst: mocks.repoFindFirst,
      update: mocks.repoUpdate,
    },
    repositoryPolicyOverride: {
      findUnique: mocks.repoOverrideFindUnique,
      upsert: mocks.repoOverrideUpsert,
      deleteMany: mocks.repoOverrideDeleteMany,
    },
    repositoryPolicyRuleOverride: {
      findMany: mocks.repoRuleFindMany,
      upsert: mocks.repoRuleUpsert,
      deleteMany: mocks.repoRuleDeleteMany,
    },
    policyTemplate: {
      findMany: mocks.policyTemplateFindMany,
    },
    auditLog: {
      create: mocks.auditLogCreate,
    },
  },
}));

import {
  getRepositoryEffectivePolicyForUser,
  resetRepositoryPolicyOverrides,
  updateRepositoryEffectivePolicyOverrides,
  upsertOrganizationPolicySet,
} from "./org-policy";

describe("Organization Policy Inheritance Server Actions (#3277)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.auth.mockResolvedValue({
      user: { id: "user-admin-1", roles: ["ADMIN"] },
    });
    mocks.resolveUserWithOrgRole.mockResolvedValue({
      id: "user-admin-1",
      organizationRole: "ADMIN",
      roles: ["ADMIN"],
    });
    mocks.policyTemplateFindMany.mockResolvedValue([
      {
        id: "tpl-secrets",
        name: "Block Exposed Secrets",
        description: "Detect leaked secrets",
        severity: "CRITICAL",
        action: "BLOCK",
        enforcementMode: "ENFORCE",
        isDefault: true,
      },
    ]);
    mocks.auditLogCreate.mockResolvedValue({ id: "audit-1" });
    mocks.repoFindFirst.mockResolvedValue({
      id: "repo-1",
      fullName: "acme/payments",
      owner: "acme",
      userId: "user-admin-1",
      skipDrafts: null,
      requestChangesOnCritical: false,
      commitEmailCheckEnabled: false,
      enabledPresets: [],
    });
    mocks.repoOverrideFindUnique.mockResolvedValue(null);
    mocks.repoRuleFindMany.mockResolvedValue([]);
  });

  it("updates organization defaults, invalidates cache, and writes audit log entry", async () => {
    const savedSet = {
      id: "org-set-1",
      organizationSlug: "acme",
      name: "Acme Security Baseline",
      gateBlockOn: "HIGH",
      gateReviewOn: "MEDIUM",
      minCommentConfidence: "MEDIUM",
      minBlockingConfidence: "HIGH",
      filterBlocking: true,
      includeDefaults: true,
      skipDrafts: false,
      requestChangesOnCritical: true,
      commitEmailCheckEnabled: false,
      enabledPresets: ["nextjs"],
      lockedSettings: ["gateBlockOn"],
      lockedPolicyIds: ["tpl-secrets"],
      ruleDefaults: [],
      updatedAt: new Date("2026-12-27T00:00:00Z"),
    };

    mocks.orgPolicyFindFirst.mockResolvedValueOnce(null).mockResolvedValueOnce(savedSet);
    mocks.orgPolicyUpsert.mockResolvedValueOnce(savedSet);

    const res = await upsertOrganizationPolicySet({
      organizationSlug: "acme",
      gateBlockOn: "HIGH",
      requestChangesOnCritical: true,
      lockedSettings: ["gateBlockOn"],
      lockedPolicyIds: ["tpl-secrets"],
    });

    expect(res.ok).toBe(true);
    expect(mocks.orgPolicyUpsert).toHaveBeenCalledTimes(1);
    expect(mocks.invalidatePolicyCache).toHaveBeenCalledWith("user-admin-1");
    expect(mocks.auditLogCreate).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "ORGANIZATION_POLICY_SET_UPDATE",
          resource: "organization:acme",
        }),
      }),
    );
  });

  it("reflects organization default updates on inheriting repositories without redeploys", async () => {
    mocks.orgPolicyFindFirst.mockResolvedValueOnce({
      id: "org-set-1",
      organizationSlug: "acme",
      name: "Acme Security Baseline",
      gateBlockOn: "HIGH",
      requestChangesOnCritical: true,
      lockedSettings: ["gateBlockOn"],
      lockedPolicyIds: [],
      ruleDefaults: [],
    });

    const first = await getRepositoryEffectivePolicyForUser("user-admin-1", "repo-1");
    expect(first?.effectivePolicy.settings.gateBlockOn).toMatchObject({
      value: "HIGH",
      origin: "organization",
      isLocked: true,
    });
    expect(first?.effectivePolicy.settings.skipDrafts.origin).toBe("default");

    // Org admin lowers gateReviewOn & enables skipDrafts in DB -> repository immediately inherits
    mocks.orgPolicyFindFirst.mockResolvedValueOnce({
      id: "org-set-1",
      organizationSlug: "acme",
      name: "Acme Security Baseline",
      gateBlockOn: "HIGH",
      gateReviewOn: "LOW",
      skipDrafts: true,
      lockedSettings: ["gateBlockOn"],
      lockedPolicyIds: [],
      ruleDefaults: [],
    });

    const second = await getRepositoryEffectivePolicyForUser("user-admin-1", "repo-1");
    expect(second?.effectivePolicy.settings.gateReviewOn).toMatchObject({
      value: "LOW",
      origin: "organization",
    });
    expect(second?.effectivePolicy.settings.skipDrafts).toMatchObject({
      value: true,
      origin: "organization",
    });
  });

  it("blocks overriding locked settings/policies and audits the blocked attempt", async () => {
    mocks.orgPolicyFindFirst.mockResolvedValue({
      id: "org-set-1",
      organizationSlug: "acme",
      gateBlockOn: "CRITICAL",
      lockedSettings: ["gateBlockOn"],
      lockedPolicyIds: ["tpl-secrets"],
      ruleDefaults: [
        {
          policyTemplateId: "tpl-secrets",
          isActive: true,
          severityOverride: "CRITICAL",
          enforcementMode: "ENFORCE",
          isLocked: true,
        },
      ],
    });

    const res = await updateRepositoryEffectivePolicyOverrides("repo-1", {
      settings: { gateBlockOn: "NONE", skipDrafts: true },
      rules: [{ policyTemplateId: "tpl-secrets", isActive: false }],
    });

    expect(res.ok).toBe(false);
    expect(res.status).toBe(409);
    expect(res.blockedAttempts).toHaveLength(2);
    expect(mocks.repoOverrideUpsert).not.toHaveBeenCalled();
    expect(mocks.auditLogCreate).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "REPOSITORY_LOCKED_POLICY_OVERRIDE_BLOCKED",
          resource: "repository:acme/payments",
        }),
      }),
    );
  });

  it("persists unlocked repository overrides and writes override audit entry", async () => {
    mocks.orgPolicyFindFirst.mockResolvedValue({
      id: "org-set-1",
      organizationSlug: "acme",
      gateBlockOn: "CRITICAL",
      skipDrafts: false,
      lockedSettings: ["gateBlockOn"],
      lockedPolicyIds: [],
      ruleDefaults: [],
    });
    mocks.repoOverrideUpsert.mockResolvedValue({ repositoryId: "repo-1", skipDrafts: true });

    const res = await updateRepositoryEffectivePolicyOverrides("repo-1", {
      settings: { skipDrafts: true },
    });

    expect(res.ok).toBe(true);
    expect(res.status).toBe(200);
    expect(mocks.repoOverrideUpsert).toHaveBeenCalledTimes(1);
    expect(mocks.invalidatePolicyCache).toHaveBeenCalledWith("user-admin-1");
    expect(mocks.auditLogCreate).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "REPOSITORY_POLICY_OVERRIDE_UPDATE",
          resource: "repository:acme/payments",
        }),
      }),
    );
  });

  it("resets repository overrides and audits the reset", async () => {
    mocks.orgPolicyFindFirst.mockResolvedValue(null);
    const res = await resetRepositoryPolicyOverrides("repo-1");

    expect(res.ok).toBe(true);
    expect(mocks.repoOverrideDeleteMany).toHaveBeenCalledWith({
      where: { repositoryId: "repo-1" },
    });
    expect(mocks.auditLogCreate).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "REPOSITORY_POLICY_OVERRIDE_RESET",
          resource: "repository:acme/payments",
        }),
      }),
    );
  });
});
