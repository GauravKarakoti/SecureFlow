/**
 * @vitest-environment jsdom
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import ChatAlertChannelsCard from "./chat-alert-channels-card";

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

vi.mock("@/lib/actions/chat-alert-channels", () => ({
  createChatAlertChannel: mocks.createChannel,
  deleteChatAlertChannel: mocks.deleteChannel,
  toggleChatAlertChannel: mocks.toggleChannel,
  testChatAlertChannel: mocks.testChannel,
}));

describe("ChatAlertChannelsCard component (#2357)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("displays existing channels with masked URLs and sends a test message", async () => {
    mocks.testChannel.mockResolvedValueOnce({ success: true });

    render(
      <ChatAlertChannelsCard
        initialChannels={[
          {
            id: "ch-1",
            name: "Security Slack",
            provider: "slack",
            maskedUrl: "https://hooks.slack.com/services/••••••••",
            minSeverity: "CRITICAL",
            organizationLogin: "acme",
            enabled: true,
            lastStatus: null,
            lastError: null,
            lastSentAt: null,
            createdAt: new Date(),
          },
        ]}
      />,
    );

    expect(screen.getByText("Security Slack")).toBeDefined();
    expect(screen.getByText("https://hooks.slack.com/services/••••••••")).toBeDefined();
    expect(screen.getByText("Min: CRITICAL")).toBeDefined();

    const testBtn = screen.getByRole("button", { name: /Send test message/i });
    fireEvent.click(testBtn);

    await waitFor(() => {
      expect(mocks.testChannel).toHaveBeenCalledWith("ch-1");
      expect(mocks.toastSuccess).toHaveBeenCalledWith("Test message delivered successfully!");
    });
  });

  it("allows adding a new Discord webhook with minimum severity", async () => {
    mocks.createChannel.mockResolvedValueOnce({
      success: true,
      channel: {
        id: "ch-2",
        name: "Discord AppSec",
        provider: "discord",
        maskedUrl: "https://discord.com/api/webhooks/123456/••••••••",
        minSeverity: "HIGH",
        organizationLogin: null,
        enabled: true,
        lastStatus: null,
        lastError: null,
        lastSentAt: null,
        createdAt: new Date(),
      },
    });

    render(<ChatAlertChannelsCard initialChannels={[]} />);

    fireEvent.change(
      screen.getByPlaceholderText(
        "https://hooks.slack.com/services/... or https://discord.com/api/webhooks/...",
      ),
      { target: { value: "https://discord.com/api/webhooks/123456/raw_secret" } },
    );
    fireEvent.change(screen.getByPlaceholderText("e.g. #security-alerts"), {
      target: { value: "Discord AppSec" },
    });
    fireEvent.change(screen.getByLabelText("Minimum severity"), {
      target: { value: "HIGH" },
    });

    fireEvent.click(screen.getByRole("button", { name: /Add Alert Channel/i }));

    await waitFor(() => {
      expect(mocks.createChannel).toHaveBeenCalledWith({
        name: "Discord AppSec",
        url: "https://discord.com/api/webhooks/123456/raw_secret",
        minSeverity: "HIGH",
        organizationLogin: null,
      });
      expect(screen.getByText("https://discord.com/api/webhooks/123456/••••••••")).toBeDefined();
    });
  });
});
