/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { RuleDismissalTable } from "./rule-dismissal-table";
import type { RuleDismissalAnalyticsResponse } from "@/lib/analytics/rule-dismissal";

const initialPayload: RuleDismissalAnalyticsResponse = {
  rules: [
    {
      ruleId: "AI_MINOR",
      source: "ai",
      totalCount: 2,
      dismissedFalsePositiveCount: 2,
      confirmedOrFixedCount: 0,
      otherDismissedCount: 0,
      openCount: 0,
      dismissalRate: 100,
      lowConfidence: true,
    },
    {
      ruleId: "SEC_NOISY_REGEX",
      source: "deterministic",
      totalCount: 10,
      dismissedFalsePositiveCount: 8,
      confirmedOrFixedCount: 2,
      otherDismissedCount: 0,
      openCount: 0,
      dismissalRate: 80,
      lowConfidence: false,
    },
  ],
  promptVersions: [
    {
      promptVersion: "2026-12-15.1",
      totalCount: 8,
      dismissedFalsePositiveCount: 2,
      confirmedOrFixedCount: 6,
      otherDismissedCount: 0,
      openCount: 0,
      dismissalRate: 25,
      confirmationRate: 75,
      lowConfidence: false,
    },
    {
      promptVersion: "unknown",
      totalCount: 4,
      dismissedFalsePositiveCount: 3,
      confirmedOrFixedCount: 1,
      otherDismissedCount: 0,
      openCount: 0,
      dismissalRate: 75,
      confirmationRate: 25,
      lowConfidence: true,
    },
  ],
  repositories: [
    { id: "repo-1", fullName: "acme/api" },
    { id: "repo-2", fullName: "acme/web" },
  ],
  summary: {
    totalRules: 2,
    totalFindings: 12,
    totalDismissedFalsePositive: 10,
    totalConfirmedOrFixed: 2,
    overallDismissalRate: 83.3,
    lowConfidenceRules: 1,
    minFindingsForConfidence: 5,
  },
  filter: {
    repositoryId: "all",
    days: 30,
    startDate: "2026-11-19T00:00:00.000Z",
    endDate: "2026-12-18T23:59:59.999Z",
  },
};

describe("RuleDismissalTable (#2921)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders sorted rules with counts, dismissal rates, and low-confidence badges", () => {
    render(<RuleDismissalTable initialData={initialPayload} />);

    const table = screen.getByTestId("rule-dismissal-table");
    const rows = table.querySelectorAll("tbody tr");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("AI_MINOR");
    expect(rows[0]).toHaveTextContent("100.0%");
    expect(rows[1]).toHaveTextContent("SEC_NOISY_REGEX");
    expect(rows[1]).toHaveTextContent("80.0%");

    // Low-confidence marker appears ONLY on AI_MINOR (total=2 < 5), not SEC_NOISY_REGEX (total=10)
    expect(screen.getByTestId("low-confidence-AI_MINOR")).toBeInTheDocument();
    expect(screen.queryByTestId("low-confidence-SEC_NOISY_REGEX")).not.toBeInTheDocument();

    const promptTable = screen.getByTestId("prompt-version-dismissal-table");
    const promptRows = promptTable.querySelectorAll("tbody tr");
    expect(promptRows).toHaveLength(2);
    expect(promptRows[0]).toHaveTextContent("2026-12-15.1");
    expect(promptRows[0]).toHaveTextContent("25.0%");
    expect(promptRows[0]).toHaveTextContent("75.0%");
    expect(promptRows[1]).toHaveTextContent("unknown");
    expect(promptRows[1]).toHaveTextContent("Legacy");
    expect(screen.getByTestId("low-confidence-prompt-unknown")).toBeInTheDocument();
  });

  it("filters by repository and date range via /api/analytics/rules", async () => {
    const filteredResponse: RuleDismissalAnalyticsResponse = {
      ...initialPayload,
      rules: [initialPayload.rules[1]!],
      summary: {
        ...initialPayload.summary,
        totalRules: 1,
        totalFindings: 10,
        overallDismissalRate: 80,
      },
      filter: {
        repositoryId: "repo-1",
        days: 7,
        startDate: "2026-12-12T00:00:00.000Z",
        endDate: "2026-12-18T23:59:59.999Z",
      },
    };

    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => filteredResponse,
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<RuleDismissalTable initialData={initialPayload} />);

    const repoSelect = screen.getByLabelText("Filter by repository");
    fireEvent.change(repoSelect, { target: { value: "repo-1" } });

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith("/api/analytics/rules?repositoryId=repo-1&days=30");
    });

    fireEvent.change(screen.getByLabelText("Start date"), { target: { value: "2026-12-01" } });
    fireEvent.change(screen.getByLabelText("End date"), { target: { value: "2026-12-10" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Dates" }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/analytics/rules?repositoryId=repo-1&from=2026-12-01&to=2026-12-10",
      );
    });
  });
});
