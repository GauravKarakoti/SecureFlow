import { describe, expect, it, vi, beforeEach } from "vitest";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { setFindingStatus, setFindingStatuses } from "./triage";
import { reconcileTriageVerdicts } from "@/lib/triage/reconcile";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";

vi.mock("@/lib/triage/reconcile", () => ({
  reconcileTriageVerdicts: vi.fn(async () => ({ updated: 0, pending: 1 })),
}));

vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: vi.fn(async (user) => user),
}));

vi.mock("next/cache", () => ({
  revalidatePath: vi.fn(),
}));

describe("triage dismissal approval enforcement (#3004)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(auth).mockResolvedValue({
      user: { id: "triager-1", role: "TRIAGER" },
    } as any);
    vi.mocked(resolveUserWithOrgRole).mockImplementation(async (user: any) => user);
    (prisma as any).repository = {
      findFirst: vi.fn(async () => ({ id: "repo-1", fullName: "acme/web" })),
      findMany: vi.fn(async () => [{ id: "repo-1", fullName: "acme/web" }]),
    };
    (prisma as any).finding = {
      findFirst: vi.fn(async () => ({ id: "finding-high", severity: "HIGH" })),
      findMany: vi.fn(async () => [
        {
          id: "finding-high",
          fingerprint: "fp-high",
          severity: "HIGH",
          scanResult: { pullRequest: { repositoryId: "repo-1" } },
        },
        {
          id: "finding-low",
          fingerprint: "fp-low",
          severity: "LOW",
          scanResult: { pullRequest: { repositoryId: "repo-1" } },
        },
      ]),
    };
    (prisma as any).dismissalApprovalRequest.findFirst.mockResolvedValue(null);
    (prisma as any).dismissalApprovalRequest.create.mockImplementation(async ({ data }: any) => ({
      id: "req-pending-1",
      ...data,
    }));
    (prisma as any).findingTriage = {
      findMany: vi.fn(async () => []),
      upsert: vi.fn(async ({ create, update }: any) => ({ ...create, ...update })),
    };
    (prisma as any).auditLog = {
      findFirst: vi.fn(async () => null),
      create: vi.fn(async ({ data }: any) => ({ id: "audit-1", ...data })),
    };
    (prisma as any).$transaction = vi.fn(async (fn: any) => fn(prisma));
  });

  it("dismisses high-severity finding immediately when policy is disabled (off by default)", async () => {
    (prisma as any).dismissalApprovalPolicy.findUnique.mockResolvedValue(null);

    const res = await setFindingStatus({
      repositoryId: "repo-1",
      fingerprint: "fp-high",
      status: "DISMISSED",
      reason: "ACCEPTED_RISK",
      note: "Legacy endpoint scheduled for removal",
    });

    expect(res.ok).toBe(true);
    expect(res.pendingApproval).toBeUndefined();
    expect(prisma.findingTriage.upsert).toHaveBeenCalledWith(
      expect.objectContaining({
        update: expect.objectContaining({ status: "DISMISSED" }),
        create: expect.objectContaining({ status: "DISMISSED" }),
      }),
    );
    expect((prisma as any).dismissalApprovalRequest.create).not.toHaveBeenCalled();
  });

  it("routes high-severity dismissal to PENDING_APPROVAL when policy is enabled and keeps gate blocking", async () => {
    (prisma as any).dismissalApprovalPolicy.findUnique.mockResolvedValue({
      id: "pol-1",
      scopeKey: "default",
      enabled: true,
      requiredSeverities: ["CRITICAL", "HIGH"],
      approverRoles: ["OWNER", "ADMIN"],
      approverUserIds: [],
    });

    const res = await setFindingStatus({
      repositoryId: "repo-1",
      fingerprint: "fp-high",
      status: "DISMISSED",
      reason: "FALSE_POSITIVE",
      note: "Protected behind auth proxy",
    });

    expect(res.ok).toBe(true);
    expect(res.pendingApproval).toBe(true);
    expect(res.approvalRequestId).toBe("req-pending-1");
    expect(res.warning).toMatch(/still blocks the gate/i);
    expect(prisma.findingTriage.upsert).toHaveBeenCalledWith(
      expect.objectContaining({
        update: expect.objectContaining({ status: "PENDING_APPROVAL", dismissedAt: null }),
        create: expect.objectContaining({ status: "PENDING_APPROVAL", dismissedAt: null }),
      }),
    );
    expect((prisma as any).dismissalApprovalRequest.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          repositoryId: "repo-1",
          fingerprint: "fp-high",
          findingSeverity: "HIGH",
          requestedStatus: "DISMISSED",
          state: "PENDING",
          requestedById: "triager-1",
        }),
      }),
    );
    expect(reconcileTriageVerdicts).toHaveBeenCalledWith("repo-1", ["fp-high"]);
  });

  it("partitions bulk dismissals so HIGH goes to PENDING_APPROVAL while LOW dismisses immediately", async () => {
    (prisma as any).dismissalApprovalPolicy.findUnique.mockResolvedValue({
      id: "pol-1",
      scopeKey: "default",
      enabled: true,
      requiredSeverities: ["CRITICAL", "HIGH"],
      approverRoles: ["OWNER", "ADMIN"],
      approverUserIds: [],
    });

    const res = await setFindingStatuses({
      items: [
        { repositoryId: "repo-1", fingerprint: "fp-high" },
        { repositoryId: "repo-1", fingerprint: "fp-low" },
      ],
      status: "DISMISSED",
      reason: "WONT_FIX",
      note: "Bulk review decision",
    });

    expect(res.ok).toBe(true);
    expect(res.pendingApproval).toBe(true);
    expect(res.pendingApprovalCount).toBe(1);
    expect(res.updatedCount).toBe(2);
    expect((prisma as any).dismissalApprovalRequest.create).toHaveBeenCalledTimes(1);
    expect(prisma.findingTriage.upsert).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { repositoryId_fingerprint: { repositoryId: "repo-1", fingerprint: "fp-low" } },
        update: expect.objectContaining({ status: "DISMISSED" }),
      }),
    );
  });
});
