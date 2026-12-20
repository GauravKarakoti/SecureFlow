/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import React from "react";
import DismissalApprovalQueue from "./dismissal-approval-queue";
import type { DismissalApprovalRequestDto } from "@/lib/triage/approval-workflow";

const { mockRefresh, mockToast } = vi.hoisted(() => ({
  mockRefresh: vi.fn(),
  mockToast: vi.fn(),
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ refresh: mockRefresh, push: vi.fn(), replace: vi.fn() }),
}));

vi.mock("@/hooks/use-toast", () => ({
  useToast: () => ({ toast: mockToast }),
}));

const sampleRequest: DismissalApprovalRequestDto = {
  id: "req-1",
  repositoryId: "repo-1",
  repositoryFullName: "acme/api",
  fingerprint: "fp-high-999999",
  findingId: "f-1",
  findingSeverity: "HIGH",
  requestedStatus: "DISMISSED",
  dismissalReason: "ACCEPTED_RISK",
  requestNote: "Mitigated at gateway",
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
};

describe("DismissalApprovalQueue (#3004)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("lets designated approver approve a pending request with a comment", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ ok: true, request: { ...sampleRequest, state: "APPROVED" } }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ requests: [] }),
      });
    global.fetch = fetchMock as any;

    render(<DismissalApprovalQueue policyEnabled={true} initialRequests={[sampleRequest]} />);

    expect(screen.getByTestId("dismissal-queue-pending-count")).toHaveTextContent("1 pending");

    fireEvent.change(screen.getByTestId("dismissal-review-comment-req-1"), {
      target: { value: "Verified compensating WAF control" },
    });
    fireEvent.click(screen.getByTestId("dismissal-approve-btn-req-1"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/dismissals/approvals/req-1/review",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({
            decision: "APPROVE",
            comment: "Verified compensating WAF control",
          }),
        }),
      );
    });
    expect(mockRefresh).toHaveBeenCalled();
  });

  it("hides approve/reject controls when current user cannot review their own request", () => {
    render(
      <DismissalApprovalQueue
        policyEnabled={true}
        initialRequests={[
          {
            ...sampleRequest,
            canReview: false,
            cannotReviewReason: "Users cannot approve or reject their own dismissal request",
          },
        ]}
      />,
    );

    expect(screen.queryByTestId("dismissal-approve-btn-req-1")).not.toBeInTheDocument();
    expect(screen.getByTestId("dismissal-cannot-review-req-1")).toHaveTextContent(
      /cannot approve or reject their own dismissal request/i,
    );
  });
});
