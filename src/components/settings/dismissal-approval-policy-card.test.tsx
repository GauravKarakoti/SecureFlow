/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import React from "react";
import DismissalApprovalPolicyCard from "./dismissal-approval-policy-card";

const { toastSuccess, toastError } = vi.hoisted(() => ({
  toastSuccess: vi.fn(),
  toastError: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: {
    success: toastSuccess,
    error: toastError,
  },
}));

describe("DismissalApprovalPolicyCard (#3004)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders disabled by default and saves updated severities and approvers", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        policy: {
          id: "pol-1",
          scopeKey: "default",
          enabled: true,
          requiredSeverities: ["CRITICAL", "HIGH"],
          approverRoles: ["OWNER", "ADMIN"],
          approverUserIds: ["sec-lead-1"],
          updatedById: "admin-1",
          createdAt: null,
          updatedAt: null,
        },
      }),
    });
    global.fetch = fetchMock as any;

    render(
      <DismissalApprovalPolicyCard
        canEdit={true}
        initialCandidates={[
          {
            id: "sec-lead-1",
            name: "Security Lead",
            email: "sec@acme.test",
            codename: null,
            role: "TRIAGER",
          },
        ]}
      />,
    );

    expect(screen.getByTestId("dismissal-policy-status-badge")).toHaveTextContent("Off by default");

    fireEvent.click(screen.getByTestId("dismissal-approval-enabled-toggle"));
    expect(screen.getByTestId("dismissal-policy-status-badge")).toHaveTextContent("Enabled");

    fireEvent.click(screen.getByTestId("dismissal-policy-user-sec-lead-1"));
    fireEvent.click(screen.getByTestId("dismissal-policy-save-button"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/settings/dismissal-policy",
        expect.objectContaining({
          method: "PUT",
          body: JSON.stringify({
            enabled: true,
            requiredSeverities: ["CRITICAL", "HIGH"],
            approverRoles: ["OWNER", "ADMIN"],
            approverUserIds: ["sec-lead-1"],
          }),
        }),
      );
    });
    expect(toastSuccess).toHaveBeenCalled();
  });
});
