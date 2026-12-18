// @vitest-environment jsdom
import React from "react";
import { describe, expect, it } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { RepositoryHealthScoreCard } from "./health-score-card";
import { buildHealthScoreCardModel } from "@/lib/repositories/health-score-remediation";

describe("RepositoryHealthScoreCard", () => {
  it("renders transparent factor deductions and top 3 remediation actions", () => {
    const input = {
      hasScans: true,
      openFindings: { critical: 2, high: 1, medium: 1, low: 0, info: 0 },
      blockedPrsLast30Days: 2,
      medianResolveTimeMs: 96 * 60 * 60 * 1000,
    };

    const model = buildHealthScoreCardModel(input, "repo-1");
    expect(model.topRemediations).toHaveLength(3);
    expect(model.topRemediations[0].id).toBe("fix-critical");

    render(<RepositoryHealthScoreCard input={input} repositoryId="repo-1" />);

    const region = screen.getByRole("region", { name: /repository health score breakdown/i });
    expect(region).toBeTruthy();
    expect(screen.getByTestId("health-score-value").textContent).toContain("/100");
    expect(screen.getByTestId("factor-deduction-critical-findings").textContent).toContain("-");
    expect(screen.getByText(/Resolve 2 critical finding/i)).toBeTruthy();
    expect(screen.getByText(/Triage 1 high-severity finding/i)).toBeTruthy();
  });

  it("toggles factor breakdown panel via accessible aria-expanded control", () => {
    render(
      <RepositoryHealthScoreCard
        input={{
          hasScans: true,
          openFindings: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
          blockedPrsLast30Days: 0,
          medianResolveTimeMs: 12 * 60 * 60 * 1000,
        }}
      />,
    );

    const toggle = screen.getByRole("button", { name: /hide factors/i });
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    fireEvent.click(toggle);
    expect(
      screen.getByRole("button", { name: /show factors/i }).getAttribute("aria-expanded"),
    ).toBe("false");
  });

  it("handles zero-scan uninitialized repositories gracefully", () => {
    render(
      <RepositoryHealthScoreCard
        input={{
          hasScans: false,
          openFindings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
          blockedPrsLast30Days: 0,
          medianResolveTimeMs: null,
        }}
      />,
    );

    expect(screen.getByTestId("health-score-empty")).toBeTruthy();
    expect(screen.getByTestId("health-score-value").textContent).toBe("Unranked");
  });
});
