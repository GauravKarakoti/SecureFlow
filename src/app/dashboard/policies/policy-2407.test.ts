import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import { parseConflictStrategy, validatePolicyImportPayload } from "@/lib/policies/export-import";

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

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: <T>(fn: T): T => fn,
  TIERS: {
    STANDARD: { limit: 60, windowSeconds: 60 },
  },
}));

vi.mock("@/lib/auth/permissions", () => ({
  can: vi.fn(() => true),
}));

vi.mock("@/lib/prisma", () => {
  const db: any = {
    $transaction: vi.fn(async (cb: any) => cb(db)),
    policyTemplate: {
      findMany: vi.fn(async () => Array.from(mockTemplates.values())),
      findFirst: vi.fn(async ({ where }: any) => {
        const needle = where?.name?.equals?.toLowerCase?.();
        return (
          Array.from(mockTemplates.values()).find((t) => t.name.toLowerCase() === needle) ?? null
        );
      }),
      findUnique: vi.fn(async ({ where }: any) => mockTemplates.get(where.id) ?? null),
      create: vi.fn(async ({ data }: any) => {
        const created = {
          id: `tpl-${mockTemplates.size + 1}`,
          createdAt: new Date(),
          ...data,
        };
        mockTemplates.set(created.id, created);
        return created;
      }),
      update: vi.fn(async ({ where, data }: any) => {
        const existing = mockTemplates.get(where.id);
        const updated = { ...existing, ...data };
        mockTemplates.set(where.id, updated);
        return updated;
      }),
      delete: vi.fn(async ({ where }: any) => {
        const existing = mockTemplates.get(where.id);
        mockTemplates.delete(where.id);
        return existing;
      }),
    },
    userPolicyToggle: {
      findMany: vi.fn(async ({ where }: any) =>
        Array.from(mockToggles.values()).filter((t) => t.userId === where.userId),
      ),
      findFirst: vi.fn(async ({ where }: any) => {
        const key = `${where.userId}:${where.policyTemplateId}`;
        return mockToggles.get(key) ?? null;
      }),
      upsert: vi.fn(async ({ where, update, create }: any) => {
        const keyObj = where.userId_policyTemplateId;
        const key = `${keyObj.userId}:${keyObj.policyTemplateId}`;
        const existing = mockToggles.get(key);
        const next = existing ? { ...existing, ...update } : { id: `tog-${key}`, ...create };
        mockToggles.set(key, next);
        return next;
      }),
    },
    policyVersion: {
      findFirst: vi.fn(async ({ where }: any) => {
        const matches = mockVersions
          .filter((v) => v.policyTemplateId === where.policyTemplateId)
          .sort((a, b) => b.versionNumber - a.versionNumber);
        return matches[0] ?? null;
      }),
      findUnique: vi.fn(
        async ({ where }: any) => mockVersions.find((v) => v.id === where.id) ?? null,
      ),
      findMany: vi.fn(async ({ where }: any) =>
        mockVersions
          .filter((v) => v.policyTemplateId === where.policyTemplateId)
          .sort((a, b) => b.versionNumber - a.versionNumber)
          .map((v) => ({
            ...v,
            editor: { id: v.userId, name: "Security Admin", email: "admin@secureflow.test" },
          })),
      ),
      create: vi.fn(async ({ data }: any) => {
        const rec = { id: `ver-${mockVersions.length + 1}`, createdAt: new Date(), ...data };
        mockVersions.push(rec);
        return rec;
      }),
    },
    auditLog: {
      create: vi.fn(async ({ data }: any) => {
        mockAuditLogs.push(data);
        return { id: `audit-${mockAuditLogs.length}`, ...data };
      }),
    },
  };
  return { default: db };
});

import { GET as exportPolicies } from "@/app/api/policies/export/route";
import { POST as importPolicies } from "@/app/api/policies/import/route";
import {
  createPolicy,
  deletePolicy,
  editPolicy,
  getPolicyVersions,
  rollbackPolicy,
  togglePolicy,
} from "./actions";

describe("Policy Export/Import, Conflict Handling, Versioning & Restore (#2407)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockTemplates.clear();
    mockToggles.clear();
    mockVersions.length = 0;
    mockAuditLogs.length = 0;
    mockAuth.mockResolvedValue({ user: { id: "user-org-a" } });
  });

  it("validates versioned JSON schema and rejects unknown keys, duplicate names, and invalid strategies", async () => {
    expect(parseConflictStrategy(undefined)).toBe("overwrite");
    expect(parseConflictStrategy("skip")).toBe("skip");
    expect(parseConflictStrategy("bad")).toBeNull();

    const dupBundle = validatePolicyImportPayload({
      version: "1.0",
      policies: [
        { name: "No Secrets", description: "Desc 1", severity: "CRITICAL", enabled: true },
        { name: "no secrets", description: "Desc 2", severity: "HIGH", enabled: false },
      ],
    });
    expect(dupBundle.success).toBe(false);
    expect(dupBundle.error).toContain("Duplicate policy name");

    // Malicious / unknown field on POST /api/policies/import leaves DB untouched
    const badRes = await importPolicies(
      new NextRequest("http://localhost:3000/api/policies/import", {
        method: "POST",
        body: JSON.stringify({
          version: "1.0",
          policies: [
            {
              name: "Exploit",
              description: "Test",
              severity: "HIGH",
              enabled: true,
              __proto_override__: "pwn",
            },
          ],
        }),
      }),
    );
    expect(badRes.status).toBe(400);
    expect(mockTemplates.size).toBe(0);
    expect(mockVersions).toHaveLength(0);
  });

  it("reproduces identical policies when exported from Org A and imported into clean Org B", async () => {
    const created = await createPolicy({
      name: "Block Raw SQL",
      description: "Require parameterized SQL queries everywhere.",
      severity: "CRITICAL",
      action: "BLOCK",
      rules: ["db/*"],
      enabled: true,
      complianceTags: ["OWASP"],
      helpUrl: "https://docs.secureflow.dev/sql",
      guidance: "Use prepared statements.",
    });
    expect(created.ok).toBe(true);

    const exportRes = await exportPolicies(
      new NextRequest("http://localhost:3000/api/policies/export"),
    );
    expect(exportRes.status).toBe(200);
    const exportedJson = await exportRes.json();
    expect(exportedJson.policies[0]).toMatchObject({
      name: "Block Raw SQL",
      helpUrl: "https://docs.secureflow.dev/sql",
      guidance: "Use prepared statements.",
      enabled: true,
    });

    // Clean account B imports the exported bundle
    mockTemplates.clear();
    mockToggles.clear();
    mockVersions.length = 0;
    mockAuditLogs.length = 0;
    mockAuth.mockResolvedValue({ user: { id: "user-org-b" } });

    const importRes = await importPolicies(
      new NextRequest("http://localhost:3000/api/policies/import", {
        method: "POST",
        body: JSON.stringify(exportedJson),
      }),
    );
    expect(importRes.status).toBe(200);
    const importBody = await importRes.json();
    expect(importBody.createdCount).toBe(1);
    const importedTpl = Array.from(mockTemplates.values())[0];
    expect(importedTpl.name).toBe("Block Raw SQL");
    expect(importedTpl.helpUrl).toBe("https://docs.secureflow.dev/sql");
    expect(mockToggles.get("user-org-b:" + importedTpl.id)?.isActive).toBe(true);
    expect(mockVersions[0].changeType).toBe("IMPORT");
    expect(mockAuditLogs.some((l) => l.action === "POLICY_IMPORT")).toBe(true);
  });

  it("handles import conflicts cleanly with skip, rename, and overwrite strategies", async () => {
    await createPolicy({
      name: "Require Auth",
      description: "Original description",
      severity: "HIGH",
      enabled: true,
    });

    const bundle = {
      version: "1.0",
      policies: [
        {
          name: "Require Auth",
          description: "Incoming updated description",
          severity: "CRITICAL",
          enabled: false,
        },
      ],
    };

    // 1. Skip conflict leaves original intact
    const skipRes = await importPolicies(
      new NextRequest("http://localhost:3000/api/policies/import?conflictStrategy=skip", {
        method: "POST",
        body: JSON.stringify(bundle),
      }),
    );
    expect(skipRes.status).toBe(200);
    expect((await skipRes.json()).skippedCount).toBe(1);
    expect(Array.from(mockTemplates.values())[0].description).toBe("Original description");

    // 2. Rename conflict creates a separate copy alongside original
    const renameRes = await importPolicies(
      new NextRequest("http://localhost:3000/api/policies/import?conflictStrategy=rename", {
        method: "POST",
        body: JSON.stringify(bundle),
      }),
    );
    expect(renameRes.status).toBe(200);
    expect((await renameRes.json()).createdCount).toBe(1);
    expect(mockTemplates.size).toBe(2);
    expect(
      Array.from(mockTemplates.values()).some((t) => t.name === "Require Auth (Imported)"),
    ).toBe(true);

    // 3. Overwrite conflict updates template & appends a new version
    const overwriteRes = await importPolicies(
      new NextRequest("http://localhost:3000/api/policies/import?conflictStrategy=overwrite", {
        method: "POST",
        body: JSON.stringify(bundle),
      }),
    );
    expect(overwriteRes.status).toBe(200);
    expect((await overwriteRes.json()).updatedCount).toBe(1);
    expect(Array.from(mockTemplates.values())[0].description).toBe("Incoming updated description");
  });

  it("records PolicyVersion on create, edit, and toggle, and restores without rewriting history", async () => {
    const created = await createPolicy({
      name: "No Hardcoded Tokens",
      description: "V1 safe rule",
      severity: "HIGH",
      enabled: true,
    });
    const templateId = created.templateId!;

    const toggledOff = await togglePolicy({ templateId, isActive: false });
    expect(toggledOff.ok).toBe(true);

    const edited = await editPolicy({
      templateId,
      description: "V3 overly strict rule",
      severity: "CRITICAL",
    });
    expect(edited.ok).toBe(true);
    expect(edited.versionNumber).toBe(3);

    const versionsBeforeRestore = await getPolicyVersions(templateId);
    expect(versionsBeforeRestore).toHaveLength(3);
    expect(versionsBeforeRestore.map((v: any) => v.versionNumber)).toEqual([3, 2, 1]);
    expect(versionsBeforeRestore[1].changeType).toBe("TOGGLE");
    expect(versionsBeforeRestore[1].isActive).toBe(false);

    // Restore back to v1 (enabled: true, description: "V1 safe rule")
    const v1 = versionsBeforeRestore.find((v: any) => v.versionNumber === 1)!;
    const restored = await rollbackPolicy({ templateId, versionId: v1.id });
    expect(restored.ok).toBe(true);
    expect(restored.versionNumber).toBe(4);

    // History now has 4 immutable versions (1..3 untouched + new version 4)
    const versionsAfterRestore = await getPolicyVersions(templateId);
    expect(versionsAfterRestore).toHaveLength(4);
    expect(mockTemplates.get(templateId).description).toBe("V1 safe rule");
    expect(mockToggles.get(`user-org-a:${templateId}`).isActive).toBe(true);
    expect(mockAuditLogs.some((l) => l.action === "POLICY_ROLLBACK")).toBe(true);
  });

  it("deletes custom policies and protects built-in templates (#2506)", async () => {
    const created = await createPolicy({
      name: "Temporary Custom Guardrail",
      description: "Temporary policy for deletion test",
      severity: "MEDIUM",
      enabled: true,
    });
    expect(created.ok).toBe(true);
    const customId = created.templateId!;

    const deleted = await deletePolicy({ templateId: customId });
    expect(deleted).toEqual({ ok: true });
    expect(mockTemplates.has(customId)).toBe(false);
    expect(mockAuditLogs.some((l) => l.action === "POLICY_DELETE")).toBe(true);

    const builtIn = await createPolicy({
      name: "Enforce Parameterized Queries",
      description: "Built-in rule",
      severity: "HIGH",
      enabled: true,
    });
    const builtInAttempt = await deletePolicy({ templateId: builtIn.templateId! });
    expect(builtInAttempt.ok).toBe(false);
    expect(builtInAttempt.error).toContain("Built-in");
    expect(mockTemplates.has(builtIn.templateId!)).toBe(true);

    const missing = await deletePolicy({ templateId: "non-existent-id" });
    expect(missing.ok).toBe(false);
    expect(missing.error).toContain("no longer exists");
  });
});
