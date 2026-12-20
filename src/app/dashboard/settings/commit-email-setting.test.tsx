// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

const mockUpdateRepositoryCommitEmailSettings = vi.fn();

vi.mock("@/lib/actions/settings", () => ({
  updateSlackWebhook: vi.fn(),
  updateTeamsWebhook: vi.fn(),
  updateVoiceAlerts: vi.fn(),
  testSlackWebhook: vi.fn(),
  testTeamsWebhook: vi.fn(),
  updateRepositoryPublicBadge: vi.fn(),
  updateRepositoryCodeScanning: vi.fn(),
  updateRepositoryPresets: vi.fn(),
  updateRepositoryScanSkipSettings: vi.fn(),
  updateRepositoryCommentOnClean: vi.fn(),
  updateRepositoryStatusLabels: vi.fn(),
  updateRepositoryRequestChangesOnCritical: vi.fn(),
  updateRepositoryCommitEmailSettings: (...args: unknown[]) =>
    mockUpdateRepositoryCommitEmailSettings(...args),
  updateWeeklyDigestPreference: vi.fn(),
  updatePrCommentFormat: vi.fn(),
  updateTimezonePreference: vi.fn(),
}));

vi.mock("@/lib/actions/baseline", () => ({
  updateRepositoryBaselineConfig: vi.fn().mockResolvedValue({ ok: true }),
  triggerRepositoryBaselineScan: vi.fn().mockResolvedValue({ ok: true, scanResultId: "scan-1" }),
}));

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() },
}));

import SettingsClient from "./settings-client";

const BASE_PROPS = {
  initialWebhookUrl: "",
  initialVoiceAlertsEnabled: false,
  initialWeeklyDigestEnabled: false,
  initialPrCommentFormat: "detailed" as const,
  initialTimezone: null,
  initialRepositories: [
    {
      id: "repo-1",
      fullName: "acme/public-web",
      owner: "acme",
      publicBadgeEnabled: false,
      codeScanningEnabled: false,
      commitEmailCheckEnabled: false,
      commitEmailAllowedDomains: ["acme.com"],
    },
  ],
};

describe("SettingsClient Commit Email Privacy Check (#3001)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockUpdateRepositoryCommitEmailSettings.mockResolvedValue({
      success: true,
      commitEmailCheckEnabled: true,
      commitEmailAllowedDomains: ["acme.com"],
    });
  });

  it("renders opt-in toggle defaulting to off and invokes server action on toggle", async () => {
    render(<SettingsClient {...BASE_PROPS} />);

    const toggle = screen.getByTestId("commit-email-privacy-toggle-repo-1");
    expect(toggle).toHaveAttribute("data-state", "unchecked");

    fireEvent.click(toggle);

    await waitFor(() => {
      expect(mockUpdateRepositoryCommitEmailSettings).toHaveBeenCalledWith("repo-1", {
        enabled: true,
      });
    });
  });

  it("allows editing and saving allowlisted email domains", async () => {
    mockUpdateRepositoryCommitEmailSettings.mockResolvedValue({
      success: true,
      commitEmailCheckEnabled: false,
      commitEmailAllowedDomains: ["acme.com", "corp.example.org"],
    });

    render(<SettingsClient {...BASE_PROPS} />);

    const input = screen.getByTestId("commit-email-domains-input-repo-1") as HTMLInputElement;
    expect(input.value).toBe("acme.com");

    fireEvent.change(input, { target: { value: "acme.com, @corp.example.org" } });
    fireEvent.click(screen.getByTestId("commit-email-domains-save-repo-1"));

    await waitFor(() => {
      expect(mockUpdateRepositoryCommitEmailSettings).toHaveBeenCalledWith("repo-1", {
        allowedDomains: ["acme.com", "@corp.example.org"],
      });
    });
  });
});
