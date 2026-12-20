/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { RepositoryGroupsPanel } from "./repository-groups-panel";
import type { RepositoryGroupsPayload } from "@/lib/repositories/groups";

describe("RepositoryGroupsPanel (#3005)", () => {
  const basePayload: RepositoryGroupsPayload = {
    groups: [
      {
        id: "g1",
        name: "Checkout",
        description: "Payment services",
        color: "#6366f1",
        repositoryCount: 2,
        repositoryIds: ["r1", "r2"],
        members: [
          {
            repositoryId: "r1",
            fullName: "acme/api",
            openFindings: 3,
            severityCounts: { critical: 1, high: 2, medium: 0, low: 0, info: 0 },
            blockedPRs: 1,
            approvedPRs: 2,
            currentPeriodFindings: 3,
            previousPeriodFindings: 1,
          },
          {
            repositoryId: "r2",
            fullName: "acme/web",
            openFindings: 2,
            severityCounts: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
            blockedPRs: 0,
            approvedPRs: 4,
            currentPeriodFindings: 2,
            previousPeriodFindings: 1,
          },
        ],
        openFindings: 5,
        severityCounts: { critical: 1, high: 3, medium: 1, low: 0, info: 0 },
        blockedPRs: 1,
        approvedPRs: 6,
        currentPeriodFindings: 5,
        previousPeriodFindings: 2,
        trendDelta: 3,
        trendPercent: 150,
        trendDirection: "up",
        createdAt: "2026-12-20T00:00:00.000Z",
        updatedAt: "2026-12-20T00:00:00.000Z",
      },
    ],
    availableRepositories: [
      { id: "r1", fullName: "acme/api" },
      { id: "r2", fullName: "acme/web" },
      { id: "r3", fullName: "acme/worker" },
    ],
  };

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders group totals matching member sums and links to Dashboard and Findings filters", () => {
    render(<RepositoryGroupsPanel initialGroupsData={basePayload} canManageGroups={true} />);

    expect(screen.getByTestId("group-open-g1")).toHaveTextContent("5");
    expect(screen.getByTestId("group-dashboard-link-g1")).toHaveAttribute(
      "href",
      "/dashboard?group=g1",
    );
    expect(screen.getByTestId("group-findings-link-g1")).toHaveAttribute(
      "href",
      "/dashboard/findings?group=g1",
    );
  });

  it("lets admins create a group, add/remove repositories, and delete groups", async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/repositories/groups" && init?.method === "POST") {
        return {
          ok: true,
          json: async () => ({
            ok: true,
            group: {
              ...basePayload.groups[0]!,
              id: "g2",
              name: "Platform",
              repositoryIds: ["r3"],
              repositoryCount: 1,
              openFindings: 0,
            },
          }),
        };
      }
      if (url === "/api/repositories/groups/g1" && init?.method === "PATCH") {
        return {
          ok: true,
          json: async () => ({
            ok: true,
            group: {
              ...basePayload.groups[0]!,
              repositoryIds: ["r1", "r3"],
            },
          }),
        };
      }
      return { ok: true, json: async () => ({ ok: true }) };
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<RepositoryGroupsPanel initialGroupsData={basePayload} canManageGroups={true} />);

    // Create group
    fireEvent.change(screen.getByLabelText("Group name"), { target: { value: "Platform" } });
    fireEvent.click(screen.getByTestId("new-group-repo-r3"));
    fireEvent.click(screen.getByTestId("create-group-submit"));

    await waitFor(() => {
      expect(screen.getByTestId("repository-group-card-g2")).toBeInTheDocument();
    });

    // Manage repositories on existing group
    fireEvent.click(screen.getByTestId("edit-members-btn-g1"));
    fireEvent.click(screen.getByTestId("edit-group-g1-repo-r2"));
    fireEvent.click(screen.getByTestId("edit-group-g1-repo-r3"));
    fireEvent.click(screen.getByTestId("save-group-members-g1"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/repositories/groups/g1",
        expect.objectContaining({
          method: "PATCH",
          body: JSON.stringify({ repositoryIds: ["r1", "r3"] }),
        }),
      );
    });

    // Delete group
    fireEvent.click(screen.getByTestId("delete-group-btn-g2"));
    await waitFor(() => {
      expect(screen.queryByTestId("repository-group-card-g2")).not.toBeInTheDocument();
    });
  });
});

