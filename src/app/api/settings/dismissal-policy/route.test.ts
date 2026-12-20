import { describe, expect, it, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import { auth } from "@/auth";
import { GET, PUT } from "./route";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import * as workflow from "@/lib/triage/approval-workflow";

vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: vi.fn(async (user) => user),
}));

vi.mock("@/lib/triage/approval-workflow", async () => {
  const actual = await vi.importActual<typeof import("@/lib/triage/approval-workflow")>(
    "@/lib/triage/approval-workflow",
  );
  return {
    ...actual,
    getDismissalApprovalPolicy: vi.fn(),
    listEligibleApproverCandidates: vi.fn(),
    updateDismissalApprovalPolicy: vi.fn(),
  };
});

describe("/api/settings/dismissal-policy (#3004)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(resolveUserWithOrgRole).mockImplementation(async (user: any) => user);
  });

  it("returns 401 when unauthenticated", async () => {
    vi.mocked(auth).mockResolvedValue(null as any);
    const res = await GET();
    expect(res.status).toBe(401);
  });

  it("returns current policy and candidates on GET", async () => {
    vi.mocked(auth).mockResolvedValue({ user: { id: "user-1", role: "VIEWER" } } as any);
    vi.mocked(workflow.getDismissalApprovalPolicy).mockResolvedValue(
      workflow.DEFAULT_DISMISSAL_APPROVAL_POLICY,
    );
    vi.mocked(workflow.listEligibleApproverCandidates).mockResolvedValue([
      { id: "admin-1", name: "Alice", email: "alice@acme.test", codename: null, role: "ADMIN" },
    ]);

    const res = await GET();
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.policy.enabled).toBe(false);
    expect(data.candidates).toHaveLength(1);
  });

  it("blocks non-admin PUT with 403 and updates policy on admin PUT", async () => {
    vi.mocked(auth).mockResolvedValue({ user: { id: "triager-1", role: "TRIAGER" } } as any);
    const forbidden = await PUT(
      new NextRequest("http://localhost/api/settings/dismissal-policy", {
        method: "PUT",
        body: JSON.stringify({ enabled: true, requiredSeverities: ["CRITICAL", "HIGH"] }),
      }),
    );
    expect(forbidden.status).toBe(403);

    vi.mocked(auth).mockResolvedValue({
      user: { id: "admin-1", organizationRole: "ADMIN" },
    } as any);
    vi.mocked(workflow.updateDismissalApprovalPolicy).mockResolvedValue({
      ok: true,
      policy: {
        ...workflow.DEFAULT_DISMISSAL_APPROVAL_POLICY,
        enabled: true,
        requiredSeverities: ["CRITICAL", "HIGH"],
      },
    });

    const okRes = await PUT(
      new NextRequest("http://localhost/api/settings/dismissal-policy", {
        method: "PUT",
        body: JSON.stringify({
          enabled: true,
          requiredSeverities: ["CRITICAL", "HIGH"],
          approverRoles: ["OWNER", "ADMIN"],
        }),
      }),
    );
    expect(okRes.status).toBe(200);
    const okData = await okRes.json();
    expect(okData.policy.enabled).toBe(true);
  });
});
