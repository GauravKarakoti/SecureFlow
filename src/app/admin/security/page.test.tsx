/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, within, fireEvent, waitFor } from "@testing-library/react";

const { mockAuth, mockResolveUser, mockRedirect, mockGetSummary } = vi.hoisted(() => ({
  mockAuth: vi.fn(),
  mockResolveUser: vi.fn(),
  mockRedirect: vi.fn((url: string) => {
    throw new Error(`NEXT_REDIRECT: ${url}`);
  }),
  mockGetSummary: vi.fn(),
}));

vi.mock("@/auth", () => ({ auth: mockAuth }));
vi.mock("@/lib/auth/org-role", () => ({ resolveUserWithOrgRole: mockResolveUser }));
vi.mock("next/navigation", () => ({ redirect: mockRedirect }));
vi.mock("@/lib/security/webhook-rejection-events", () => ({
  getWebhookSecuritySummary: mockGetSummary,
}));
vi.mock("@/components/time-ago", () => ({
  TimeAgo: ({ date }: { date: Date | string }) => (
    <span data-testid="time-ago">{String(date)}</span>
  ),
}));

import AdminSecurityPage from "./page";

describe("AdminSecurityPage (/admin/security) (#2730)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("redirects non-admin users away from the security page", async () => {
    mockAuth.mockResolvedValueOnce({ user: { id: "viewer-1", role: "VIEWER" } });
    mockResolveUser.mockResolvedValueOnce({ id: "viewer-1", role: "VIEWER", roles: ["VIEWER"] });

    await expect(AdminSecurityPage()).rejects.toThrow("NEXT_REDIRECT: /");
  });

  it("renders rejected webhook counts, threshold alert badge, and hashed source events", async () => {
    mockAuth.mockResolvedValueOnce({ user: { id: "owner-1", role: "OWNER" } });
    mockResolveUser.mockResolvedValueOnce({ id: "owner-1", role: "OWNER", roles: ["OWNER"] });
    mockGetSummary.mockResolvedValueOnce({
      total24h: 15,
      total7d: 42,
      totalAllTime: 100,
      uniqueSources24h: 4,
      reasonBreakdown: [{ reason: "BAD_SIGNATURE", count: 15 }],
      recentEvents: [
        {
          id: "sec-1",
          type: "WEBHOOK_SIGNATURE_REJECTED",
          sourceHash: "abcdef0123456789abcdef0123456789",
          reason: "BAD_SIGNATURE",
          deliveryId: "del-xyz",
          eventType: "push",
          createdAt: "2026-12-14T12:00:00.000Z",
        },
      ],
      thresholdConfig: { threshold: 10, windowSeconds: 300, enabled: true },
      thresholdExceeded: true,
    });

    const jsx = await AdminSecurityPage();
    render(jsx);

    expect(screen.getByText("Security Events")).toBeInTheDocument();
    expect(within(screen.getByTestId("metric-rejections-24h")).getByText("15")).toBeInTheDocument();
    expect(within(screen.getByTestId("metric-rejections-7d")).getByText("42")).toBeInTheDocument();
    expect(within(screen.getByTestId("metric-unique-sources")).getByText("4")).toBeInTheDocument();
    expect(screen.getByTestId("probing-alert-badge")).toBeInTheDocument();

    const row = screen.getByTestId("security-event-row-sec-1");
    expect(within(row).getByText("abcdef0123456789abcdef0123456789")).toBeInTheDocument();
    expect(within(row).getByText("BAD_SIGNATURE")).toBeInTheDocument();
  });

  it("refreshes security events live from /api/admin/security/events", async () => {
    mockAuth.mockResolvedValueOnce({ user: { id: "owner-1", role: "OWNER" } });
    mockResolveUser.mockResolvedValueOnce({ id: "owner-1", role: "OWNER", roles: ["OWNER"] });
    mockGetSummary.mockResolvedValueOnce({
      total24h: 1,
      total7d: 1,
      totalAllTime: 1,
      uniqueSources24h: 1,
      reasonBreakdown: [{ reason: "MISSING_SIGNATURE", count: 1 }],
      recentEvents: [],
      thresholdConfig: { threshold: 10, windowSeconds: 300, enabled: true },
      thresholdExceeded: false,
    });

    const fetchMock = vi.fn(async () => ({
      ok: true,
      json: async () => ({
        total24h: 12,
        total7d: 18,
        totalAllTime: 25,
        uniqueSources24h: 3,
        reasonBreakdown: [{ reason: "BAD_SIGNATURE", count: 12 }],
        recentEvents: [
          {
            id: "sec-2",
            type: "WEBHOOK_SIGNATURE_REJECTED",
            sourceHash: "fedcba9876543210fedcba9876543210",
            reason: "BAD_SIGNATURE",
            deliveryId: "del-new",
            eventType: "pull_request",
            createdAt: "2026-12-19T12:00:00.000Z",
          },
        ],
        thresholdConfig: { threshold: 10, windowSeconds: 300, enabled: true },
        thresholdExceeded: true,
      }),
    }));
    vi.stubGlobal("fetch", fetchMock);

    const jsx = await AdminSecurityPage();
    render(jsx);

    fireEvent.click(screen.getByTestId("refresh-security-events-button"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith("/api/admin/security/events", {
        method: "GET",
        cache: "no-store",
      });
      expect(
        within(screen.getByTestId("metric-rejections-24h")).getByText("12"),
      ).toBeInTheDocument();
      expect(screen.getByTestId("probing-alert-badge")).toBeInTheDocument();
      expect(screen.getByTestId("security-event-row-sec-2")).toBeInTheDocument();
    });
  });
});
