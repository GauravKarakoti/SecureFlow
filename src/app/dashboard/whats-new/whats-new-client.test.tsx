/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import WhatsNewHistoryClient from "./whats-new-client";
import { getChangelogEntries, getLatestChangelogVersion } from "@/lib/changelog";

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

describe("WhatsNewHistoryClient full history page (#3080)", () => {
  it("lists all changelog entries and supports category and search filtering", () => {
    const entries = getChangelogEntries();
    const latestVersion = getLatestChangelogVersion(entries);

    render(
      <WhatsNewHistoryClient
        entries={entries}
        latestVersion={latestVersion}
        lastSeenVersion="4.1.0"
      />,
    );

    expect(screen.getByRole("heading", { name: "What's New in SecureFlow" })).toBeInTheDocument();

    for (const entry of entries) {
      expect(screen.getByText(entry.title)).toBeInTheDocument();
    }

    // Filter by New Rules category
    fireEvent.click(screen.getByRole("button", { name: "New Rules" }));
    const ruleEntries = entries.filter((e) => e.category === "rule");
    const featureEntries = entries.filter((e) => e.category === "feature");
    for (const e of ruleEntries) {
      expect(screen.getByText(e.title)).toBeInTheDocument();
    }
    for (const e of featureEntries) {
      expect(screen.queryByText(e.title)).not.toBeInTheDocument();
    }

    // Reset filter and search by keyword
    fireEvent.click(screen.getByRole("button", { name: "All Updates" }));
    const searchInput = screen.getByLabelText("Search changelog entries");
    fireEvent.change(searchInput, { target: { value: "SARIF" } });
    expect(
      screen.getByText("Inline Suppressions, Java & Go Framework Rules & OASIS SARIF 2.1.0"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("Enterprise SAML 2.0 / OIDC SSO & Active Session Controls"),
    ).not.toBeInTheDocument();
  });
});
