import { describe, it, expect, vi, beforeEach } from "vitest";

const { mockAuth, mockTemplates, mockToggles, mockVersions, mockAuditLogs, mockRevalidatePath } =
  vi.hoisted(() => ({
    mockAuth: vi.fn(),
    mockTemplates: new Map<string, any>(),
    mockToggles: new Map<string, any>(),
    mockVersions: [] as any[],
    mockAuditLogs: [] as any[],
    mockRevalidatePath: vi.fn(),
  }));

vi.mock("@/auth", () => ({
  auth: mockAuth,
}));

vi.mock("next/cache", () => ({
  revalidatePath: mockRevalidatePath,
}));

vi.mock("@/lib/policies/policy-cache", () => ({
  invalidatePolicyCache: vi.fn(async () => {}),
}));

vi.mock("@/lib/auth/permissions", () => ({
  can: vi.fn(() => true),
}));

vi.mock("@/lib/prisma", () => {
  const db: any = {
    $transaction: vi.fn(async (cb: any) => cb(db)),
    policyTemplate: {
      findFirst: vi.fn(async ({ where }: any) => {
        const needle = where?.name?.equals?.toLowerCase?.();
        return (
          Array.from(mockTemplates.values()).find((t) => t.name.toLowerCase() === needle) ?? null
        );
      }),
      findUnique: vi.fn(async ({ where }: any) => mockTemplates.get(where.id) ?? null),
      create: vi.fn(async ({ data }: any) => {
        const created = { id: `tpl-${mockTemplates.size + 1}`, createdAt: new Date(), ...data };
        mockTemplates.set(created.id, created);
        return created;
      }),
      update: vi.fn(async ({ where, data }: any) => {
        const existing = mockTemplates.get(where.id);
        const updated = { ...existing, ...data };
        mockTemplates.set(where.id, updated);
        return updated;
      }),
    },
    userPolicyToggle: {
      upsert: vi.fn(async ({ where, create }: any) => {
        const key = `${where.userId_policyTemplateId.userId}:${where.userId_policyTemplateId.policyTemplateId}`;
        mockToggles.set(key, create);
        return create;
      }),
    },
    policyVersion: {
      findFirst: vi.fn(async ({ where }: any) => {
        const matches = mockVersions
          .filter((v) => v.policyTemplateId === where.policyTemplateId)
          .sort((a, b) => b.versionNumber - a.versionNumber);
        return matches[0] ?? null;
      }),
      create: vi.fn(async ({ data }: any) => {
        const row = { id: `ver-${mockVersions.length + 1}`, ...data };
        mockVersions.push(row);
        return row;
      }),
    },
    auditLog: {
      create: vi.fn(async ({ data }: any) => {
        mockAuditLogs.push(data);
        return data;
      }),
    },
  };
  return { default: db };
});

import { createPolicy, editPolicy } from "./actions";
import { POLICY_DESCRIPTION_MAX_LENGTH, POLICY_NAME_MAX_LENGTH } from "@/lib/policies/versioning";

describe("Policy Server Validation — Valid, Duplicate, Empty & Over-length (#2539)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockTemplates.clear();
    mockToggles.clear();
    mockVersions.length = 0;
    mockAuditLogs.length = 0;
    mockAuth.mockResolvedValue({
      user: { id: "user-1", roles: ["ADMIN"], organizationRole: "ADMIN" },
    });
  });

  it("creates a valid custom policy cleanly", async () => {
    const res = await createPolicy({
      name: "  Require Parameterized Queries  ",
      description: "Flag any string-concatenated SQL query.",
      severity: "CRITICAL",
      action: "BLOCK",
      enabled: true,
    });

    expect(res).toEqual({
      ok: true,
      templateId: "tpl-1",
      versionNumber: 1,
    });
    expect(mockTemplates.get("tpl-1")?.name).toBe("Require Parameterized Queries");
  });

  it("rejects duplicate names case-insensitively with a clear field error on name", async () => {
    const first = await createPolicy({
      name: "Block Hardcoded Secrets",
      description: "Detect hardcoded credentials",
      severity: "HIGH",
    });
    expect(first.ok).toBe(true);

    const dup = await createPolicy({
      name: "  block hardcoded secrets  ",
      description: "Different description",
      severity: "CRITICAL",
    });

    expect(dup.ok).toBe(false);
    expect(dup.error).toBe('A policy named "block hardcoded secrets" already exists.');
    expect(dup.fieldErrors).toEqual({
      name: 'A policy named "block hardcoded secrets" already exists.',
    });
    expect(mockTemplates.size).toBe(1);
  });

  it("rejects empty name and empty description on server with fieldErrors", async () => {
    const emptyName = await createPolicy({
      name: "   ",
      description: "Valid description",
      severity: "HIGH",
    });
    expect(emptyName.ok).toBe(false);
    expect(emptyName.error).toBe("Policy name cannot be empty");
    expect(emptyName.fieldErrors?.name).toBe("Policy name cannot be empty");

    const emptyDesc = await createPolicy({
      name: "Valid Name",
      description: "   ",
      severity: "HIGH",
    });
    expect(emptyDesc.ok).toBe(false);
    expect(emptyDesc.error).toBe("Policy description cannot be empty");
    expect(emptyDesc.fieldErrors?.description).toBe("Policy description cannot be empty");
  });

  it("enforces max lengths for name and description on server in createPolicy and editPolicy", async () => {
    const longName = "A".repeat(POLICY_NAME_MAX_LENGTH + 1);
    const overNameRes = await createPolicy({
      name: longName,
      description: "Valid description",
      severity: "HIGH",
    });
    expect(overNameRes.ok).toBe(false);
    expect(overNameRes.error).toBe(
      `Policy name cannot exceed ${POLICY_NAME_MAX_LENGTH} characters`,
    );
    expect(overNameRes.fieldErrors?.name).toBe(
      `Policy name cannot exceed ${POLICY_NAME_MAX_LENGTH} characters`,
    );

    const longDesc = "D".repeat(POLICY_DESCRIPTION_MAX_LENGTH + 1);
    const overDescCreateRes = await createPolicy({
      name: "Valid Name",
      description: longDesc,
      severity: "HIGH",
    });
    expect(overDescCreateRes.ok).toBe(false);
    expect(overDescCreateRes.error).toBe(
      `Policy description cannot exceed ${POLICY_DESCRIPTION_MAX_LENGTH} characters`,
    );
    expect(overDescCreateRes.fieldErrors?.description).toBe(
      `Policy description cannot exceed ${POLICY_DESCRIPTION_MAX_LENGTH} characters`,
    );

    const created = await createPolicy({
      name: "Editable Policy",
      description: "Initial description",
      severity: "MEDIUM",
    });
    expect(created.ok).toBe(true);

    const overDescEditRes = await editPolicy({
      templateId: created.templateId!,
      description: longDesc,
      severity: "HIGH",
    });
    expect(overDescEditRes.ok).toBe(false);
    expect(overDescEditRes.error).toBe(
      `Policy description cannot exceed ${POLICY_DESCRIPTION_MAX_LENGTH} characters`,
    );
    expect(overDescEditRes.fieldErrors?.description).toBe(
      `Policy description cannot exceed ${POLICY_DESCRIPTION_MAX_LENGTH} characters`,
    );
  });
});
