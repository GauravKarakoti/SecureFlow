import { describe, it, expect, vi, beforeEach } from "vitest";
import React from "react";

const { mockAuth, mockRedirect, mockNotFound, mockFetchRepositoryOverview } = vi.hoisted(() => ({
  mockAuth: vi.fn(),
  mockRedirect: vi.fn(() => {
    throw new Error("NEXT_REDIRECT");
  }),
  mockNotFound: vi.fn(() => {
    throw new Error("NEXT_NOT_FOUND");
  }),
  mockFetchRepositoryOverview: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: mockAuth,
}));

vi.mock("next/navigation", () => ({
  redirect: mockRedirect,
  notFound: mockNotFound,
}));

vi.mock("@/lib/repositories/detail-service", () => ({
  fetchRepositoryOverview: mockFetchRepositoryOverview,
}));

vi.mock("./repository-detail-client", () => ({
  default: ({ overview }: { overview: unknown }) =>
    React.createElement("div", { "data-testid": "repo-detail-client" }, JSON.stringify(overview)),
}));

import RepositoryDetailPage from "./page";

describe("RepositoryDetailPage (#2601)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("redirects unauthenticated visitors to sign-in", async () => {
    mockAuth.mockResolvedValueOnce(null);

    await expect(
      RepositoryDetailPage({ params: Promise.resolve({ id: "repo-1" }) }),
    ).rejects.toThrow("NEXT_REDIRECT");
    expect(mockRedirect).toHaveBeenCalledWith("/api/auth/signin");
  });

  it("calls notFound when the user does not have access to the repository", async () => {
    mockAuth.mockResolvedValueOnce({ user: { id: "user-1" } });
    mockFetchRepositoryOverview.mockResolvedValueOnce(null);

    await expect(
      RepositoryDetailPage({ params: Promise.resolve({ id: "repo-other-user" }) }),
    ).rejects.toThrow("NEXT_NOT_FOUND");
    expect(mockFetchRepositoryOverview).toHaveBeenCalledWith("user-1", "repo-other-user");
    expect(mockNotFound).toHaveBeenCalledTimes(1);
  });

  it("passes fetched repository overview to the client view when authorized", async () => {
    const overview = {
      repository: { id: "repo-1", fullName: "acme/api" },
      recentScans: [],
      openVsFixed: { open: 0, fixed: 0, dismissed: 0, total: 0, fixRate: 0 },
      triggeredPolicies: [],
      totalScans: 0,
    };
    mockAuth.mockResolvedValueOnce({ user: { id: "user-1" } });
    mockFetchRepositoryOverview.mockResolvedValueOnce(overview);

    const element = (await RepositoryDetailPage({
      params: Promise.resolve({ id: "repo-1" }),
    })) as React.ReactElement<{ overview: unknown }>;

    expect(mockFetchRepositoryOverview).toHaveBeenCalledWith("user-1", "repo-1");
    expect(element.props.overview).toEqual(overview);
  });
});
