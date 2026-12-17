/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import SettingsClient from "./settings-client";

const { toastSuccessMock, toastErrorMock, updateRepositoryStatusLabelsMock } = vi.hoisted(() => ({
  toastSuccessMock: vi.fn(),
  toastErrorMock: vi.fn(),
  updateRepositoryStatusLabelsMock: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: {
    success: toastSuccessMock,
    error: toastErrorMock,
  },
}));

vi.mock("@/lib/actions/settings", () => ({
  updateSlackWebhook: vi.fn(),
  updateTeamsWebhook: vi.fn(),
  testSlackWebhook: vi.fn(),
  testTeamsWebhook: vi.fn(),
  updateVoiceAlerts: vi.fn(),
  updateRepositoryPublicBadge: vi.fn(),
  updateWeeklyDigestPreference: vi.fn(),
  updateRepositoryCodeScanning: vi.fn(),
  updateRepositoryPresets: vi.fn(),
  updateRepositoryScanSkipSettings: vi.fn(),
  updateRepositoryStatusLabels: updateRepositoryStatusLabelsMock,
  updatePrCommentFormat: vi.fn(),
  updateTimezonePreference: vi.fn(),
}));

vi.mock("@/lib/actions/baseline", () => ({
  updateRepositoryBaselineConfig: vi.fn().mockResolvedValue({ ok: true }),
  triggerRepositoryBaselineScan: vi.fn().mockResolvedValue({ ok: true, scanResultId: "scan-1" }),
}));

describe("Pull Request Status Labels repository setting (#2727)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("is disabled by default and persists toggle via updateRepositoryStatusLabels", async () => {
    updateRepositoryStatusLabelsMock.mockResolvedValueOnce({
      success: true,
      statusLabelsEnabled: true,
    });

    render(
      <SettingsClient
        initialWebhookUrl=""
        initialVoiceAlertsEnabled={false}
        initialRepositories={[
          {
            id: "repo-1",
            fullName: "acme/api",
            owner: "acme",
            publicBadgeEnabled: false,
            codeScanningEnabled: false,
            statusLabelsEnabled: false,
          },
        ]}
      />,
    );

    const toggle = screen.getByTestId("status-labels-toggle-repo-1");
    expect(toggle).toHaveAttribute("data-state", "unchecked");
    expect(
      screen.getByText(
        /Disabled by default — relies on Check Run status without adding PR labels/i,
      ),
    ).toBeInTheDocument();

    fireEvent.click(toggle);

    await waitFor(() => {
      expect(updateRepositoryStatusLabelsMock).toHaveBeenCalledWith("repo-1", true);
      expect(toggle).toHaveAttribute("data-state", "checked");
      expect(toastSuccessMock).toHaveBeenCalledWith("Pull request status labels enabled.");
    });
  });

  it("rolls back the switch state if updateRepositoryStatusLabels fails", async () => {
    updateRepositoryStatusLabelsMock.mockResolvedValueOnce({
      success: false,
      error: "Forbidden",
    });

    render(
      <SettingsClient
        initialWebhookUrl=""
        initialVoiceAlertsEnabled={false}
        initialRepositories={[
          {
            id: "repo-1",
            fullName: "acme/api",
            owner: "acme",
            publicBadgeEnabled: false,
            codeScanningEnabled: false,
            statusLabelsEnabled: false,
          },
        ]}
      />,
    );

    const toggle = screen.getByTestId("status-labels-toggle-repo-1");
    expect(toggle).toHaveAttribute("data-state", "unchecked");

    fireEvent.click(toggle);

    await waitFor(() => {
      expect(updateRepositoryStatusLabelsMock).toHaveBeenCalledWith("repo-1", true);
      expect(toggle).toHaveAttribute("data-state", "unchecked");
      expect(toastErrorMock).toHaveBeenCalledWith("Forbidden");
    });
  });
});
