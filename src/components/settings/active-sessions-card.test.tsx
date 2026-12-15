/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

const { mockSignOut, mockToastSuccess, mockToastError } = vi.hoisted(() => ({
  mockSignOut: vi.fn(async () => {}),
  mockToastSuccess: vi.fn(),
  mockToastError: vi.fn(),
}));

vi.mock("next-auth/react", () => ({
  signOut: mockSignOut,
}));

vi.mock("sonner", () => ({
  toast: {
    success: mockToastSuccess,
    error: mockToastError,
  },
}));

vi.mock("@/components/time-ago", () => ({
  TimeAgo: ({ date }: { date: Date | string }) => (
    <span data-testid="time-ago">{String(date)}</span>
  ),
}));

import ActiveSessionsCard from "./active-sessions-card";

describe("ActiveSessionsCard (#2729)", () => {
  const sampleSessions = [
    {
      id: "sess-current",
      userAgent: "Chrome on Linux",
      ipPrefix: "203.0.113.0/24",
      createdAt: "2026-12-14T10:00:00.000Z",
      lastSeenAt: "2026-12-15T10:00:00.000Z",
      expires: "2027-12-14T10:00:00.000Z",
      isCurrent: true,
    },
    {
      id: "sess-lost-device",
      userAgent: "Safari on iOS",
      ipPrefix: "198.51.100.0/24",
      createdAt: "2026-12-10T10:00:00.000Z",
      lastSeenAt: "2026-12-11T10:00:00.000Z",
      expires: "2027-12-10T10:00:00.000Z",
      isCurrent: false,
    },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders active sessions, marks current session, and revokes another session without signing out", async () => {
    const fetchMock = vi.fn(async () => ({
      ok: true,
      json: async () => ({ success: true, revokedCurrent: false }),
    }));
    vi.stubGlobal("fetch", fetchMock);

    render(<ActiveSessionsCard initialSessions={sampleSessions} />);

    const currentRow = screen.getByTestId("session-row-sess-current");
    expect(within(currentRow).getByTestId("current-session-badge")).toHaveTextContent(
      "Current session",
    );
    expect(within(currentRow).getByText("Chrome on Linux")).toBeInTheDocument();
    expect(within(currentRow).getByText("203.0.113.0/24")).toBeInTheDocument();

    const lostRow = screen.getByTestId("session-row-sess-lost-device");
    expect(within(lostRow).queryByTestId("current-session-badge")).toBeNull();
    expect(within(lostRow).getByText("Safari on iOS")).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("revoke-session-sess-lost-device"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith("/api/settings/sessions/sess-lost-device", {
        method: "DELETE",
      });
      expect(screen.queryByTestId("session-row-sess-lost-device")).toBeNull();
    });
    expect(mockSignOut).not.toHaveBeenCalled();
  });

  it("signs out the current session when its action button is clicked", async () => {
    const fetchMock = vi.fn(async () => ({
      ok: true,
      json: async () => ({ success: true, revokedCurrent: true }),
    }));
    vi.stubGlobal("fetch", fetchMock);

    render(<ActiveSessionsCard initialSessions={sampleSessions} />);

    fireEvent.click(screen.getByTestId("revoke-session-sess-current"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith("/api/settings/sessions/sess-current", {
        method: "DELETE",
      });
      expect(mockSignOut).toHaveBeenCalledWith({ callbackUrl: "/login" });
    });
  });

  it("revokes all sessions and triggers signOut on Sign out everywhere", async () => {
    const fetchMock = vi.fn(async () => ({
      ok: true,
      json: async () => ({ success: true, revokedCount: 2, revokedCurrent: true }),
    }));
    vi.stubGlobal("fetch", fetchMock);

    render(<ActiveSessionsCard initialSessions={sampleSessions} />);

    fireEvent.click(screen.getByTestId("sign-out-everywhere-button"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith("/api/settings/sessions/revoke-all", {
        method: "POST",
      });
      expect(screen.getByTestId("active-sessions-empty")).toBeInTheDocument();
      expect(mockSignOut).toHaveBeenCalledWith({ callbackUrl: "/login" });
    });
  });
});
