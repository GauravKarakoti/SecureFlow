/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import React from "react";

vi.mock("next/link", () => ({
  default: ({ href, children }: { href: string; children: React.ReactNode }) => (
    <a href={href}>{children}</a>
  ),
}));

import { PullRequestScanHistory } from "./pr-scan-history";

describe("PullRequestScanHistory (#2550)", () => {
  it("renders an explicit empty state when the PR has no scan history", () => {
    render(<PullRequestScanHistory scans={[]} />);

    expect(screen.getByText("Scan History (0)")).toBeInTheDocument();
    expect(screen.getByTestId("pr-scan-history-empty")).toBeInTheDocument();
    expect(screen.getByText("No scans recorded yet")).toBeInTheDocument();
    expect(screen.queryByTestId("pr-scan-history-list")).toBeNull();
  });

  it("lists each scan in order with commit SHA, result, findings count, and stage timings when recorded", () => {
    render(
      <PullRequestScanHistory
        scans={[
          {
            id: "scan-latest",
            headSha: "abc1234deadbeef",
            createdAt: new Date("2026-12-07T10:00:00Z"),
            policyDecision: "PASS",
            findingsCount: 0,
            stageTimings: {
              diffFetchMs: 420,
              llmMs: 2500,
              postingMs: 180,
              totalMs: 3100,
            },
          },
          {
            id: "scan-older",
            headSha: "def5678cafebabe",
            createdAt: new Date("2026-12-07T09:00:00Z"),
            policyDecision: "BLOCK",
            findingsCount: 3,
            stageTimings: null,
          },
        ]}
      />,
    );

    expect(screen.getByText("Scan History (2)")).toBeInTheDocument();
    const list = screen.getByTestId("pr-scan-history-list");
    const shaBadges = within(list).getAllByTestId("scan-commit-sha");
    expect(shaBadges.map((el) => el.textContent)).toEqual(["abc1234", "def5678"]);

    const firstRow = screen.getByTestId("scan-history-row-scan-latest");
    expect(within(firstRow).getByText("Latest push")).toBeInTheDocument();
    expect(within(firstRow).getByText("PASS")).toBeInTheDocument();
    expect(within(firstRow).getByText("0")).toBeInTheDocument();
    expect(within(firstRow).getByText("Diff fetch: 420ms")).toBeInTheDocument();
    expect(within(firstRow).getByText("LLM: 2.5s")).toBeInTheDocument();
    expect(within(firstRow).getByText("Posting: 180ms")).toBeInTheDocument();
    expect(within(firstRow).getByText("(Total: 3.1s)")).toBeInTheDocument();

    const secondRow = screen.getByTestId("scan-history-row-scan-older");
    expect(within(secondRow).getByText("Push #1")).toBeInTheDocument();
    expect(within(secondRow).getByText("BLOCK")).toBeInTheDocument();
    expect(within(secondRow).getByText("3")).toBeInTheDocument();
    expect(within(secondRow).queryByTestId("scan-stage-timings")).toBeNull();
    expect(within(secondRow).queryByTestId("scan-cached-badge")).toBeNull();
  });

  it("renders a Cached result badge for scans that reused cached results (#2731)", () => {
    render(
      <PullRequestScanHistory
        scans={[
          {
            id: "scan-cached",
            headSha: "111222333444",
            createdAt: new Date("2026-12-14T10:00:00Z"),
            policyDecision: "PASS",
            findingsCount: 0,
            reusedFromCache: true,
          },
          {
            id: "scan-fresh",
            headSha: "555666777888",
            createdAt: new Date("2026-12-14T09:00:00Z"),
            policyDecision: "PASS",
            findingsCount: 0,
            reusedFromCache: false,
          },
        ]}
      />,
    );

    expect(
      within(screen.getByTestId("scan-history-row-scan-cached")).getByTestId("scan-cached-badge"),
    ).toHaveTextContent("Cached result");
    expect(
      within(screen.getByTestId("scan-history-row-scan-fresh")).queryByTestId("scan-cached-badge"),
    ).toBeNull();
  });
});
