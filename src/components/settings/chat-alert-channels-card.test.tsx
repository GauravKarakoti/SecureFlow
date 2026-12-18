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
  testTelegramCredentials: vi.fn(),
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
  testTelegramCredentials: mocks.testTelegramCredentials,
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

  it("supports configuring, testing, and saving a Telegram Bot destination (#2842)", async () => {
    mocks.testTelegramCredentials.mockResolvedValueOnce({
      success: false,
      error: "Invalid Telegram bot token (HTTP 401).",
    });
    mocks.createChannel.mockResolvedValueOnce({
      success: true,
      channel: {
        id: "ch-tg-1",
        name: "Team Telegram",
        provider: "telegram",
        maskedUrl: "Telegram Bot (123•••:••••••••) → Chat -100••••7890",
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

    render(<ChatAlertChannelsCard initialChannels={[]} />);

    fireEvent.click(screen.getByTestId("channel-type-telegram"));
    fireEvent.change(screen.getByLabelText("Telegram Bot Token"), {
      target: { value: "123456789:AAH_BadBotToken_123456789012345" },
    });
    fireEvent.change(screen.getByLabelText("Telegram Chat ID"), {
      target: { value: "-1001234567890" },
    });

    fireEvent.click(screen.getByTestId("test-telegram-credentials"));
    await waitFor(() => {
      expect(mocks.testTelegramCredentials).toHaveBeenCalledWith({
        botToken: "123456789:AAH_BadBotToken_123456789012345",
        chatId: "-1001234567890",
        minSeverity: "HIGH",
      });
      expect(mocks.toastError).toHaveBeenCalledWith("Invalid Telegram bot token (HTTP 401).");
    });

    fireEvent.click(screen.getByRole("button", { name: /Add Alert Channel/i }));
    await waitFor(() => {
      expect(mocks.createChannel).toHaveBeenCalledWith({
        provider: "telegram",
        botToken: "123456789:AAH_BadBotToken_123456789012345",
        chatId: "-1001234567890",
        name: undefined,
        minSeverity: "HIGH",
        organizationLogin: null,
      });
      expect(screen.getByText("Telegram")).toBeDefined();
    });

    fireEvent.click(screen.getByRole("button", { name: /Send test message/i }));
    await waitFor(() => {
      expect(mocks.testChannel).toHaveBeenCalledWith("ch-tg-1");
      expect(mocks.toastSuccess).toHaveBeenCalledWith("Test message delivered successfully!");
    });
  });
});
