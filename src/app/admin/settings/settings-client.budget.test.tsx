/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import InstallationSettingsClient from "./settings-client";

const mockUpdateTokenBudget = vi.fn();

vi.mock("@/lib/actions/installation-settings", () => ({
  updateInstallationSettings: vi.fn().mockResolvedValue({ ok: true }),
}));

vi.mock("@/lib/actions/token-budget", () => ({
  updateInstallationTokenBudget: (...args: unknown[]) => mockUpdateTokenBudget(...args),
}));

vi.mock("sonner", () => ({
  toast: {
    success: vi.fn(),
    error: vi.fn(),
  },
}));

describe("InstallationSettingsClient token budget UI (#2135)", () => {
  beforeEach(() => {
    mockUpdateTokenBudget.mockReset();
  });

  it("displays monthly token consumption progress bar and saves limit & fallback behavior", async () => {
    mockUpdateTokenBudget.mockResolvedValue({
      ok: true,
      status: {
        installationId: "default",
        monthKey: "2026-11",
        resetsAt: "2026-12-01T00:00:00.000Z",
        budget: 500_000,
        usedTokens: 425_000,
        remainingTokens: 75_000,
        percentUsed: 85,
        warningThresholdReached: true,
        exhausted: false,
        exhaustedAction: "PAUSE_SCANS",
        alert80SentThisMonth: true,
        alert100SentThisMonth: false,
      },
    });

    render(
      <InstallationSettingsClient
        initialSettings={{
          installationId: "default",
          gateBlockOn: "CRITICAL",
          gateReviewOn: "MEDIUM",
          minCommentConfidence: "MEDIUM",
          includeDefaults: true,
          skipDrafts: false,
          skipAuthors: [],
          lockedSettings: [],
        }}
        initialBudgetOverview={{
          monthKey: "2026-11",
          resetsAt: "2026-12-01T00:00:00.000Z",
          installations: [
            {
              installationId: "default",
              monthKey: "2026-11",
              resetsAt: "2026-12-01T00:00:00.000Z",
              budget: 500_000,
              usedTokens: 425_000,
              remainingTokens: 75_000,
              percentUsed: 85,
              warningThresholdReached: true,
              exhausted: false,
              exhaustedAction: "DETERMINISTIC_ONLY",
              alert80SentThisMonth: true,
              alert100SentThisMonth: false,
            },
          ],
        }}
      />,
    );

    expect(screen.getByTestId("token-budget-usage-text")).toHaveTextContent(
      "425,000 / 500,000 tokens (85%)",
    );
    expect(screen.getByTestId("token-budget-status-badge")).toHaveTextContent("Warning (85%)");
    expect(screen.getByTestId("token-budget-progress")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Pause Scans Until Reset" }));
    fireEvent.click(screen.getByTestId("save-token-budget-btn"));

    await waitFor(() => {
      expect(mockUpdateTokenBudget).toHaveBeenCalledWith({
        installationId: "default",
        monthlyTokenBudget: "500000",
        budgetExhaustedAction: "PAUSE_SCANS",
      });
    });
  });
});
