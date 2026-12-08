/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import SettingsClient from "./settings-client";

const { toastSuccessMock, toastErrorMock, updatePrCommentFormatMock } = vi.hoisted(() => ({
  toastSuccessMock: vi.fn(),
  toastErrorMock: vi.fn(),
  updatePrCommentFormatMock: vi.fn(),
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
  updatePrCommentFormat: updatePrCommentFormatMock,
  updateTimezonePreference: vi.fn(),
}));

vi.mock("@/lib/actions/baseline", () => ({
  updateRepositoryBaselineConfig: vi.fn().mockResolvedValue({ ok: true }),
  triggerRepositoryBaselineScan: vi.fn().mockResolvedValue({ ok: true, scanResultId: "scan-1" }),
}));

describe("SettingsClient PR Comment Format (#2540)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("defaults to detailed mode and allows switching to compact mode", async () => {
    updatePrCommentFormatMock.mockResolvedValueOnce({ success: true, format: "compact" });

    render(<SettingsClient initialWebhookUrl="" initialVoiceAlertsEnabled={false} />);

    const detailedBtn = screen.getByTestId("pr-comment-format-detailed");
    const compactBtn = screen.getByTestId("pr-comment-format-compact");

    expect(detailedBtn).toHaveAttribute("aria-checked", "true");
    expect(compactBtn).toHaveAttribute("aria-checked", "false");

    fireEvent.click(compactBtn);

    await waitFor(() => {
      expect(updatePrCommentFormatMock).toHaveBeenCalledWith("compact");
      expect(compactBtn).toHaveAttribute("aria-checked", "true");
      expect(detailedBtn).toHaveAttribute("aria-checked", "false");
      expect(toastSuccessMock).toHaveBeenCalledWith(
        "PR comments switched to compact summary mode.",
      );
    });
  });

  it("renders compact as active when initialPrCommentFormat is compact and rolls back on error", async () => {
    updatePrCommentFormatMock.mockRejectedValueOnce(new Error("Permission denied"));

    render(
      <SettingsClient
        initialWebhookUrl=""
        initialVoiceAlertsEnabled={false}
        initialPrCommentFormat="compact"
      />,
    );

    const detailedBtn = screen.getByTestId("pr-comment-format-detailed");
    const compactBtn = screen.getByTestId("pr-comment-format-compact");
    expect(compactBtn).toHaveAttribute("aria-checked", "true");

    fireEvent.click(detailedBtn);

    await waitFor(() => {
      expect(updatePrCommentFormatMock).toHaveBeenCalledWith("detailed");
      expect(compactBtn).toHaveAttribute("aria-checked", "true");
      expect(toastErrorMock).toHaveBeenCalledWith("Permission denied");
    });
  });
});
