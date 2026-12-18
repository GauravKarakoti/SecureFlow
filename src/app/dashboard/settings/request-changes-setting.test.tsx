/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

const { mockUpdateRequestChanges, mockToastSuccess, mockToastError } = vi.hoisted(() => ({
  mockUpdateRequestChanges: vi.fn(),
  mockToastSuccess: vi.fn(),
  mockToastError: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: {
    success: mockToastSuccess,
    error: mockToastError,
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
  updatePrCommentFormat: vi.fn(),
  updateTimezonePreference: vi.fn(),
  updateRepositoryRequestChangesOnCritical: mockUpdateRequestChanges,
}));

vi.mock("@/lib/actions/baseline", () => ({
  updateRepositoryBaselineConfig: vi.fn().mockResolvedValue({ ok: true }),
  triggerRepositoryBaselineScan: vi.fn().mockResolvedValue({ ok: true, scanResultId: "scan-1" }),
}));

vi.mock("@/lib/actions/notifications", () => ({
  updateNotificationPreferences: vi.fn().mockResolvedValue({ ok: true }),
}));

import SettingsClient from "./settings-client";

describe("Request changes on CRITICAL findings repository setting (#2728)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    Object.defineProperty(window, "location", {
      writable: true,
      value: { origin: "" },
    });
  });

  it("is off by default and persists toggle via updateRepositoryRequestChangesOnCritical", async () => {
    mockUpdateRequestChanges.mockResolvedValueOnce({
      success: true,
      requestChangesOnCritical: true,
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
            requestChangesOnCritical: false,
          },
        ]}
      />,
    );

    const toggle = screen.getByTestId("request-changes-critical-toggle-repo-1");
    expect(toggle).toHaveAttribute("aria-checked", "false");
    expect(
      screen.getByText(/Disabled by default — relies on Check Run status alone/i),
    ).toBeInTheDocument();

    fireEvent.click(toggle);

    await waitFor(() => {
      expect(mockUpdateRequestChanges).toHaveBeenCalledWith("repo-1", true);
      expect(mockToastSuccess).toHaveBeenCalledWith(
        "PR REQUEST_CHANGES review on CRITICAL findings enabled.",
      );
    });
    expect(screen.getByText(/requires pull_requests: write/i)).toBeInTheDocument();
  });
});
