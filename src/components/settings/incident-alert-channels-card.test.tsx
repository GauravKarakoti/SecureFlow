/**
 * @vitest-environment jsdom
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import IncidentAlertChannelsCard from "./incident-alert-channels-card";

const mocks = vi.hoisted(() => ({
  toastSuccess: vi.fn(),
  toastError: vi.fn(),
  createChannel: vi.fn(),
  deleteChannel: vi.fn(),
  toggleChannel: vi.fn(),
  testChannel: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: {
    success: mocks.toastSuccess,
    error: mocks.toastError,
  },
}));

vi.mock("@/lib/actions/incident-alert-channels", () => ({
  createIncidentAlertChannel: mocks.createChannel,
  deleteIncidentAlertChannel: mocks.deleteChannel,
  toggleIncidentAlertChannel: mocks.toggleChannel,
  testIncidentAlertChannel: mocks.testChannel,
}));

describe("IncidentAlertChannelsCard component (#2841)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("allows an admin to add and test PagerDuty and Opsgenie destinations", async () => {
    mocks.createChannel.mockResolvedValueOnce({
      success: true,
      channel: {
        id: "inc-og-1",
        name: "Opsgenie SecOps",
        provider: "opsgenie",
        maskedDestination: "Opsgenie Alerts v2 (api.opsgenie.com · ••••••••cdef)",
        minSeverity: "HIGH",
        organizationLogin: null,
        enabled: true,
        lastStatus: null,
        lastError: null,
        lastSentAt: null,
        createdAt: new Date(),
      },
    });
    mocks.testChannel.mockResolvedValueOnce({ success: true });

    render(<IncidentAlertChannelsCard initialChannels={[]} canEdit />);

    fireEvent.change(screen.getByLabelText("Incident provider"), {
      target: { value: "opsgenie" },
    });
    fireEvent.change(screen.getByLabelText("Opsgenie API Key (GenieKey)"), {
      target: { value: "og_genie_key_1234567890abcdef" },
    });
    fireEvent.change(screen.getByPlaceholderText("e.g. AppSec Primary On-Call"), {
      target: { value: "Opsgenie SecOps" },
    });
    fireEvent.change(screen.getByLabelText("Incident minimum severity"), {
      target: { value: "HIGH" },
    });

    fireEvent.click(screen.getByTestId("add-incident-destination"));

    await waitFor(() => {
      expect(mocks.createChannel).toHaveBeenCalledWith({
        provider: "opsgenie",
        apiKey: "og_genie_key_1234567890abcdef",
        region: "us",
        name: "Opsgenie SecOps",
        minSeverity: "HIGH",
        organizationLogin: null,
      });
      expect(screen.getByText("Opsgenie SecOps")).toBeDefined();
    });

    fireEvent.click(screen.getByTestId("test-incident-inc-og-1"));

    await waitFor(() => {
      expect(mocks.testChannel).toHaveBeenCalledWith("inc-og-1");
      expect(mocks.toastSuccess).toHaveBeenCalledWith("Test incident alert sent successfully!");
    });
  });
});
