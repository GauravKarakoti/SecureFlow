import { describe, expect, it, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import { auth } from "@/auth";
import { GET } from "./route";
import { POST as REVIEW_POST } from "./[id]/review/route";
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
    listDismissalApprovalRequests: vi.fn(),
    reviewDismissalApprovalRequest: vi.fn(),
  };
});

describe("/api/dismissals/approvals & /review (#3004)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(resolveUserWithOrgRole).mockImplementation(async (user: any) => user);
  });

  it("lists pending dismissal approval requests", async () => {
    vi.mocked(auth).mockResolvedValue({
      user: { id: "admin-1", organizationRole: "ADMIN" },
    } as any);
    vi.mocked(workflow.listDismissalApprovalRequests).mockResolvedValue({
      requests: [
        {
          id: "req-1",
          repositoryId: "repo-1",
          repositoryFullName: "acme/api",
          fingerprint: "fp-high-1",
          findingId: "f-1",
          findingSeverity: "HIGH",
          requestedStatus: "DISMISSED",
          dismissalReason: "ACCEPTED_RISK",
          requestNote: "Protected by WAF",
          expiresAt: null,
          state: "PENDING",
          requestedById: "triager-1",
          requestedBy: { id: "triager-1", name: "Bob", email: "bob@acme.test", codename: null },
          reviewedById: null,
          reviewedBy: null,
          reviewComment: null,
          reviewedAt: null,
          createdAt: "2026-12-20T00:00:00.000Z",
          updatedAt: "2026-12-20T00:00:00.000Z",
          canReview: true,
          cannotReviewReason: null,
        },
      ],
      policy: {
        ...workflow.DEFAULT_DISMISSAL_APPROVAL_POLICY,
        enabled: true,
      },
    });

    const res = await GET(
      new NextRequest("http://localhost/api/dismissals/approvals?state=PENDING"),
    );
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.requests).toHaveLength(1);
    expect(data.isDesignatedApprover).toBe(true);
  });

  it("handles self-approval 403 and valid approval 200 on POST /review", async () => {
    vi.mocked(auth).mockResolvedValue({
      user: { id: "triager-1", organizationRole: "OWNER" },
    } as any);
    vi.mocked(workflow.reviewDismissalApprovalRequest).mockResolvedValueOnce({
      ok: false,
      status: 403,
      error: "Users cannot approve or reject their own dismissal request",
    });

    const selfRes = await REVIEW_POST(
      new NextRequest("http://localhost/api/dismissals/approvals/req-1/review", {
        method: "POST",
        body: JSON.stringify({ decision: "APPROVE", comment: "Self attempt" }),
      }),
      { params: Promise.resolve({ id: "req-1" }) },
    );
    expect(selfRes.status).toBe(403);

    vi.mocked(auth).mockResolvedValue({
      user: { id: "admin-1", organizationRole: "ADMIN" },
    } as any);
    vi.mocked(workflow.reviewDismissalApprovalRequest).mockResolvedValueOnce({
      ok: true,
      request: {
        id: "req-1",
        repositoryId: "repo-1",
        repositoryFullName: "acme/api",
        fingerprint: "fp-high-1",
        findingId: "f-1",
        findingSeverity: "HIGH",
        requestedStatus: "DISMISSED",
        dismissalReason: "ACCEPTED_RISK",
        requestNote: "Protected by WAF",
        expiresAt: null,
        state: "APPROVED",
        requestedById: "triager-1",
        requestedBy: null,
        reviewedById: "admin-1",
        reviewedBy: null,
        reviewComment: "Approved after compensating control review",
        reviewedAt: "2026-12-20T01:00:00.000Z",
        createdAt: "2026-12-20T00:00:00.000Z",
        updatedAt: "2026-12-20T01:00:00.000Z",
        canReview: false,
        cannotReviewReason: "Request already approved",
      },
    });

    const okRes = await REVIEW_POST(
      new NextRequest("http://localhost/api/dismissals/approvals/req-1/review", {
        method: "POST",
        body: JSON.stringify({
          decision: "APPROVE",
          comment: "Approved after compensating control review",
        }),
      }),
      { params: Promise.resolve({ id: "req-1" }) },
    );
    expect(okRes.status).toBe(200);
    const data = await okRes.json();
    expect(data.request.state).toBe("APPROVED");
  });
});
