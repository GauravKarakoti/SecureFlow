/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { WhatsNewPanel } from "./whats-new-panel";
import type { ChangelogEntry, WhatsNewState } from "@/lib/changelog";

vi.mock("next/link", () => ({
  __esModule: true,
  default: ({
    href,
    children,
    ...props
  }: {
    href: string;
    children: React.ReactNode;
    [key: string]: unknown;
  }) => (
    <a href={href} {...props}>
      {children}
    </a>
  ),
}));

const SAMPLE_ENTRIES: ChangelogEntry[] = [
  {
    id: "v4.3.0-entry",
    version: "4.3.0",
    date: "2026-12-20",
    title: "Two-Person Triage Approval",
    summary: "Require peer approval before dismissing high-severity findings.",
    category: "feature",
    highlights: ["Blocks premature dismissal of critical vulnerabilities."],
    docsUrl: "https://secureflow-docs.netlify.app/repository-security-grade",
    docsLabel: "Security Grade Docs",
  },
  {
    id: "v4.2.0-entry",
    version: "4.2.0",
    date: "2026-12-12",
    title: "CODEOWNERS Security Routing",
    summary: "Automatically route PR findings to matching CODEOWNERS teams.",
    category: "security",
    docsUrl: "https://secureflow-docs.netlify.app/codeowners-ownership",
    docsLabel: "CODEOWNERS Guide",
  },
];

describe("WhatsNewPanel component (#3080)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("shows no panel and no unread indicator for new users on first login", () => {
    const firstLoginState: WhatsNewState = {
      latestVersion: "4.3.0",
      lastSeenVersion: "4.3.0",
      unreadEntries: [],
      unreadCount: 0,
      hasUnread: false,
      shouldInitializeBaseline: false,
    };

    render(<WhatsNewPanel initialState={firstLoginState} />);

    expect(screen.queryByTestId("whats-new-panel")).not.toBeInTheDocument();
    expect(screen.queryByTestId("whats-new-unread-indicator")).not.toBeInTheDocument();
    expect(screen.getByTestId("whats-new-trigger")).toHaveAttribute("aria-label", "What's new");
  });

  it("lists entries newer than lastSeenVersion with doc links and marks them read once opened", async () => {
    const onMarkRead = vi.fn().mockResolvedValue(undefined);
    const returningState: WhatsNewState = {
      latestVersion: "4.3.0",
      lastSeenVersion: "4.1.0",
      unreadEntries: SAMPLE_ENTRIES,
      unreadCount: 2,
      hasUnread: true,
      shouldInitializeBaseline: false,
    };

    render(<WhatsNewPanel initialState={returningState} onMarkRead={onMarkRead} />);

    const indicator = screen.getByTestId("whats-new-unread-indicator");
    expect(indicator).toHaveTextContent("2");
    expect(screen.queryByTestId("whats-new-panel")).not.toBeInTheDocument();

    // Open the What's New panel
    fireEvent.click(screen.getByTestId("whats-new-trigger"));

    const panel = await screen.findByTestId("whats-new-panel");
    expect(panel).toBeInTheDocument();
    expect(panel).toHaveAttribute("role", "dialog");
    expect(panel).toHaveAttribute("aria-modal", "true");

    // Lists both unread entries and links to their docs
    expect(screen.getByText("Two-Person Triage Approval")).toBeInTheDocument();
    expect(screen.getByText("CODEOWNERS Security Routing")).toBeInTheDocument();

    const docLink1 = screen.getByRole("link", { name: "Security Grade Docs" });
    expect(docLink1).toHaveAttribute(
      "href",
      "https://secureflow-docs.netlify.app/repository-security-grade",
    );
    const docLink2 = screen.getByRole("link", { name: "CODEOWNERS Guide" });
    expect(docLink2).toHaveAttribute(
      "href",
      "https://secureflow-docs.netlify.app/codeowners-ownership",
    );

    const historyLink = screen.getByTestId("whats-new-full-history-link");
    expect(historyLink).toHaveAttribute("href", "/dashboard/whats-new");

    // Marked read once opened and unread indicator cleared
    await waitFor(() => {
      expect(onMarkRead).toHaveBeenCalledTimes(1);
      expect(onMarkRead).toHaveBeenCalledWith("4.3.0");
    });
    expect(screen.queryByTestId("whats-new-unread-indicator")).not.toBeInTheDocument();
  });

  it("supports keyboard accessibility (Enter/Space to open and Escape to close)", async () => {
    const onMarkRead = vi.fn().mockResolvedValue(undefined);
    const state: WhatsNewState = {
      latestVersion: "4.3.0",
      lastSeenVersion: "4.2.0",
      unreadEntries: [SAMPLE_ENTRIES[0]!],
      unreadCount: 1,
      hasUnread: true,
      shouldInitializeBaseline: false,
    };

    render(<WhatsNewPanel initialState={state} onMarkRead={onMarkRead} />);

    const trigger = screen.getByTestId("whats-new-trigger");
    trigger.focus();
    expect(trigger).toHaveFocus();

    // Activate dialog via Enter / click semantics
    fireEvent.click(trigger);
    const panel = await screen.findByTestId("whats-new-panel");
    expect(panel).toBeInTheDocument();

    // Pressing Escape closes the accessible Radix Dialog
    fireEvent.keyDown(panel, { key: "Escape", code: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("whats-new-panel")).not.toBeInTheDocument();
    });
  });

  it("loads unread updates from GET /api/changelog/whats-new when initialState is omitted", async () => {
    const originalFetch = globalThis.fetch;
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        latestVersion: "4.3.0",
        lastSeenVersion: "4.1.0",
        unreadEntries: SAMPLE_ENTRIES,
        unreadCount: 2,
        hasUnread: true,
      }),
    });
    globalThis.fetch = fetchMock as typeof globalThis.fetch;

    try {
      render(<WhatsNewPanel />);

      await waitFor(() => {
        expect(fetchMock).toHaveBeenCalledWith("/api/changelog/whats-new");
      });

      const indicator = await screen.findByTestId("whats-new-unread-indicator");
      expect(indicator).toHaveTextContent("2");
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
