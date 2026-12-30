/**
 * @vitest-environment jsdom
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import SettingsClient from "./settings-client";

const {
  toastSuccessMock,
  toastErrorMock,
  updateSlackWebhookMock,
  updateTeamsWebhookMock,
  testSlackWebhookMock,
  testTeamsWebhookMock,
  updateRepositoryPublicBadgeMock,
  updateWeeklyDigestPreferenceMock,
  updateRepositoryScanSkipSettingsMock,
  updateRepositoryCommentOnCleanMock,
  updatePrCommentFormatMock,
  updateTimezonePreferenceMock,
} = vi.hoisted(() => ({
  toastSuccessMock: vi.fn(),
  toastErrorMock: vi.fn(),
  updateSlackWebhookMock: vi.fn(),
  updateTeamsWebhookMock: vi.fn(),
  testSlackWebhookMock: vi.fn(),
  testTeamsWebhookMock: vi.fn(),
  updateRepositoryPublicBadgeMock: vi.fn(),
  updateWeeklyDigestPreferenceMock: vi.fn(),
  updateRepositoryScanSkipSettingsMock: vi.fn(),
  updateRepositoryCommentOnCleanMock: vi.fn(),
  updatePrCommentFormatMock: vi.fn(),
  updateTimezonePreferenceMock: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: {
    success: toastSuccessMock,
    error: toastErrorMock,
  },
}));

vi.mock("@/lib/actions/settings", () => ({
  updateSlackWebhook: updateSlackWebhookMock,
  updateTeamsWebhook: updateTeamsWebhookMock,
  testSlackWebhook: testSlackWebhookMock,
  testTeamsWebhook: testTeamsWebhookMock,
  updateVoiceAlerts: vi.fn(),
  updateRepositoryPublicBadge: updateRepositoryPublicBadgeMock,
  updateWeeklyDigestPreference: updateWeeklyDigestPreferenceMock,
  updateRepositoryCodeScanning: vi.fn(),
  updateRepositoryPresets: vi.fn(),
  updateRepositoryScanSkipSettings: updateRepositoryScanSkipSettingsMock,
  updateRepositoryCommentOnClean: updateRepositoryCommentOnCleanMock,
  updatePrCommentFormat: updatePrCommentFormatMock,
  updateTimezonePreference: updateTimezonePreferenceMock,
}));

vi.mock("@/lib/actions/baseline", () => ({
  updateRepositoryBaselineConfig: vi.fn().mockResolvedValue({ ok: true }),
  triggerRepositoryBaselineScan: vi.fn().mockResolvedValue({ ok: true, scanResultId: "scan-1" }),
}));

describe("SettingsClient component (#1333)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    Object.defineProperty(window, "location", {
      writable: true,
      value: { origin: "" },
    });
  });

  it("renders with initial webhook URL", () => {
    render(
      <SettingsClient
        initialWebhookUrl="https://hooks.slack.com/services/initial"
        initialVoiceAlertsEnabled={false}
      />,
    );

    const input = screen.getByPlaceholderText(
      "https://hooks.slack.com/services/...",
    ) as HTMLInputElement;
    expect(input.value).toBe("https://hooks.slack.com/services/initial");
    expect(screen.getByRole("button", { name: /Save Settings/i })).toBeDefined();
  });

  it("renders with empty input when initialWebhookUrl is null", () => {
    render(<SettingsClient initialWebhookUrl={null} initialVoiceAlertsEnabled={false} />);

    const input = screen.getByPlaceholderText(
      "https://hooks.slack.com/services/...",
    ) as HTMLInputElement;
    expect(input.value).toBe("");
  });

  it("updates form input state when user types", () => {
    render(<SettingsClient initialWebhookUrl="" initialVoiceAlertsEnabled={false} />);

    const input = screen.getByPlaceholderText(
      "https://hooks.slack.com/services/...",
    ) as HTMLInputElement;
    fireEvent.change(input, {
      target: { value: "https://hooks.slack.com/services/T00/B00/XXXXX" },
    });

    expect(input.value).toBe("https://hooks.slack.com/services/T00/B00/XXXXX");
  });

  it("submits updated webhook URL and displays success toast", async () => {
    updateSlackWebhookMock.mockResolvedValueOnce({ success: true });

    render(<SettingsClient initialWebhookUrl="" initialVoiceAlertsEnabled={false} />);

    const input = screen.getByPlaceholderText("https://hooks.slack.com/services/...");
    fireEvent.change(input, {
      target: { value: "https://hooks.slack.com/services/new-url" },
    });

    const saveButton = screen.getByRole("button", { name: /Save Settings/i });
    fireEvent.click(saveButton);

    await waitFor(() => {
      expect(updateSlackWebhookMock).toHaveBeenCalledWith(
        "https://hooks.slack.com/services/new-url",
      );
      expect(toastSuccessMock).toHaveBeenCalledWith("Settings saved successfully.");
    });
  });

  it("displays error toast when update action fails", async () => {
    updateSlackWebhookMock.mockRejectedValueOnce(new Error("Invalid webhook URL format"));

    render(
      <SettingsClient
        initialWebhookUrl="https://hooks.slack.com/services/old"
        initialVoiceAlertsEnabled={false}
      />,
    );

    const saveButton = screen.getByRole("button", { name: /Save Settings/i });
    fireEvent.click(saveButton);

    await waitFor(() => {
      expect(updateSlackWebhookMock).toHaveBeenCalledWith("https://hooks.slack.com/services/old");
      expect(toastErrorMock).toHaveBeenCalledWith("Invalid webhook URL format");
    });
  });

  it("submits updated Teams webhook URL and allows testing Teams webhook", async () => {
    updateTeamsWebhookMock.mockResolvedValueOnce({ success: true });
    testTeamsWebhookMock.mockResolvedValueOnce({ success: true });

    render(
      <SettingsClient
        initialWebhookUrl=""
        initialTeamsWebhookUrl="https://outlook.office.com/webhook/test"
        initialVoiceAlertsEnabled={false}
      />,
    );

    const teamsInput = screen.getByPlaceholderText(
      "https://outlook.office.com/webhook/...",
    ) as HTMLInputElement;
    expect(teamsInput.value).toBe("https://outlook.office.com/webhook/test");

    const saveTeamsButton = screen.getByRole("button", { name: /Save Teams Settings/i });
    fireEvent.click(saveTeamsButton);

    await waitFor(() => {
      expect(updateTeamsWebhookMock).toHaveBeenCalledWith(
        "https://outlook.office.com/webhook/test",
      );
      expect(toastSuccessMock).toHaveBeenCalledWith("Teams settings saved successfully.");
    });

    const testTeamsButton = screen.getByRole("button", { name: /Test Teams Webhook/i });
    fireEvent.click(testTeamsButton);

    await waitFor(() => {
      expect(testTeamsWebhookMock).toHaveBeenCalledWith("https://outlook.office.com/webhook/test");
      expect(toastSuccessMock).toHaveBeenCalledWith(
        "Microsoft Teams test notification sent successfully!",
      );
    });
  });

  it("allows testing Slack webhook", async () => {
    testSlackWebhookMock.mockResolvedValueOnce({ success: true });

    render(
      <SettingsClient
        initialWebhookUrl="https://hooks.slack.com/services/test"
        initialVoiceAlertsEnabled={false}
      />,
    );

    const testSlackButton = screen.getByRole("button", { name: /Test Webhook/i });
    fireEvent.click(testSlackButton);

    await waitFor(() => {
      expect(testSlackWebhookMock).toHaveBeenCalledWith("https://hooks.slack.com/services/test");
      expect(toastSuccessMock).toHaveBeenCalledWith("Slack test notification sent successfully!");
    });
  });

  it("renders repository status badges section with empty message when no repos", () => {
    render(
      <SettingsClient
        initialWebhookUrl=""
        initialVoiceAlertsEnabled={false}
        initialRepositories={[]}
      />,
    );

    expect(screen.getByText("Repository Status Badges")).toBeDefined();
    expect(
      screen.getByText(/No repositories connected yet. Sync your repositories/i),
    ).toBeDefined();
  });

  it("renders repositories and allows toggling public badge", async () => {
    updateRepositoryPublicBadgeMock.mockResolvedValueOnce({ success: true });

    render(
      <SettingsClient
        initialWebhookUrl=""
        initialVoiceAlertsEnabled={false}
        initialRepositories={[
          {
            id: "repo-1",
            fullName: "acme/repo-one",
            owner: "acme",
            publicBadgeEnabled: false,
            codeScanningEnabled: false,
          },
        ]}
      />,
    );

    expect(screen.getByText("acme/repo-one")).toBeDefined();
    expect(screen.getByText("Public badge disabled — returns neutral unknown badge")).toBeDefined();

    const switchToggle = screen.getByLabelText("Toggle public badge for acme/repo-one");
    fireEvent.click(switchToggle);

    await waitFor(() => {
      expect(updateRepositoryPublicBadgeMock).toHaveBeenCalledWith("repo-1", true);
      expect(toastSuccessMock).toHaveBeenCalledWith("Public status badge enabled.");
    });
  });

  it("renders badge preview and markdown copy button when badge is enabled", async () => {
    Object.defineProperty(window, "location", {
      writable: true,
      value: { origin: "https://secure-flow-six.vercel.app" },
    });
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, {
      clipboard: { writeText: writeTextMock },
    });

    render(
      <SettingsClient
        initialWebhookUrl=""
        initialVoiceAlertsEnabled={false}
        initialRepositories={[
          {
            id: "repo-2",
            fullName: "acme/repo-two",
            owner: "acme",
            publicBadgeEnabled: true,
            codeScanningEnabled: false,
          },
        ]}
      />,
    );

    expect(screen.getByText("Public badge enabled — shows latest scan status")).toBeDefined();
    expect(screen.getByAltText("acme/repo-two badge").getAttribute("src")).toBe(
      "https://secure-flow-six.vercel.app/api/badge/acme/repo-two",
    );

    const copyBtn = screen.getByRole("button", { name: /Copy Markdown/i });
    fireEvent.click(copyBtn);

    expect(writeTextMock).toHaveBeenCalledWith(
      "[![SecureFlow Status](https://secure-flow-six.vercel.app/api/badge/acme/repo-two)](https://secure-flow-six.vercel.app)",
    );
    expect(toastSuccessMock).toHaveBeenCalledWith("Badge Markdown copied to clipboard!");
  });

  it("renders weekly digest card and allows toggling preference", async () => {
    updateWeeklyDigestPreferenceMock.mockResolvedValueOnce({
      success: true,
      enabled: false,
    });

    render(
      <SettingsClient
        initialWebhookUrl=""
        initialVoiceAlertsEnabled={false}
        initialWeeklyDigestEnabled={true}
      />,
    );

    expect(screen.getByText("Weekly Security Digest")).toBeDefined();
    const digestSwitch = screen.getByLabelText("Enable weekly security digest");
    expect(digestSwitch).toBeDefined();

    fireEvent.click(digestSwitch);

    await waitFor(() => {
      expect(updateWeeklyDigestPreferenceMock).toHaveBeenCalledWith(false);
      expect(toastSuccessMock).toHaveBeenCalledWith("Weekly security digest disabled.");
    });
  });

  it("handles weekly digest toggle error and reverts state", async () => {
    updateWeeklyDigestPreferenceMock.mockRejectedValueOnce(new Error("Network error"));

    render(
      <SettingsClient
        initialWebhookUrl=""
        initialVoiceAlertsEnabled={false}
        initialWeeklyDigestEnabled={true}
      />,
    );

    const digestSwitch = screen.getByLabelText("Enable weekly security digest");
    fireEvent.click(digestSwitch);

    await waitFor(() => {
      expect(updateWeeklyDigestPreferenceMock).toHaveBeenCalledWith(false);
      expect(toastErrorMock).toHaveBeenCalledWith("Network error");
    });
  });

  it("allows toggling baseline scans for a repository (#2011)", async () => {
    const { updateRepositoryBaselineConfig } = await import("@/lib/actions/baseline");
    render(
      <SettingsClient
        initialWebhookUrl=""
        initialVoiceAlertsEnabled={false}
        initialRepositories={[
          {
            id: "repo-baseline-1",
            fullName: "acme/baseline-repo",
            owner: "acme",
            publicBadgeEnabled: false,
            codeScanningEnabled: false,
            baselineScanEnabled: false,
            baselineFrequency: "weekly",
            baselineFileLimit: 50,
          },
        ]}
      />,
    );

    expect(screen.getByText("Scheduled Baseline Security Scans")).toBeDefined();
    const toggle = screen.getByLabelText("Toggle baseline scans for acme/baseline-repo");
    fireEvent.click(toggle);

    await waitFor(() => {
      expect(updateRepositoryBaselineConfig).toHaveBeenCalledWith("repo-baseline-1", {
        enabled: true,
      });
      expect(toastSuccessMock).toHaveBeenCalledWith("Scheduled baseline scanning enabled.");
    });
  });

  it("renders Pull Request Scan Filters and updates draft skip, label skip, and custom label", async () => {
    updateRepositoryScanSkipSettingsMock
      .mockResolvedValueOnce({ success: true, skipDrafts: true })
      .mockResolvedValueOnce({ success: true, skipLabel: "no-sec-scan" })
      .mockResolvedValueOnce({ success: true, skipLabelEnabled: false });

    render(
      <SettingsClient
        initialWebhookUrl=""
        initialVoiceAlertsEnabled={false}
        initialRepositories={[
          {
            id: "repo-skip",
            fullName: "acme/skip-repo",
            owner: "acme",
            publicBadgeEnabled: false,
            codeScanningEnabled: false,
            skipDrafts: false,
            skipLabelEnabled: true,
            skipLabel: "skip-secureflow",
            effectiveSettings: {
              gateBlockOn: { value: "CRITICAL", source: "built-in", isLocked: false },
              gateReviewOn: { value: "HIGH", source: "built-in", isLocked: false },
              minCommentConfidence: { value: "MEDIUM", source: "built-in", isLocked: false },
              includeDefaults: { value: true, source: "built-in", isLocked: false },
              skipDrafts: { value: false, source: "built-in", isLocked: false },
              skipAuthors: { value: [], source: "built-in", isLocked: false },
            },
          },
        ]}
      />,
    );

    expect(screen.getByText("Pull Request Scan Filters")).toBeDefined();

    const skipDraftsToggle = screen.getByLabelText("Skip draft pull requests for acme/skip-repo");
    fireEvent.click(skipDraftsToggle);

    await waitFor(() => {
      expect(updateRepositoryScanSkipSettingsMock).toHaveBeenCalledWith("repo-skip", {
        skipDrafts: true,
      });
      expect(toastSuccessMock).toHaveBeenCalledWith(
        "Draft pull requests will be skipped until ready for review.",
      );
    });

    const labelInput = screen.getByLabelText(
      "Skip label name for acme/skip-repo",
    ) as HTMLInputElement;
    fireEvent.change(labelInput, { target: { value: "no-sec-scan" } });
    fireEvent.click(screen.getByTestId("skip-label-save-repo-skip"));

    await waitFor(() => {
      expect(updateRepositoryScanSkipSettingsMock).toHaveBeenCalledWith("repo-skip", {
        skipLabel: "no-sec-scan",
      });
      expect(toastSuccessMock).toHaveBeenCalledWith("Skip label updated to 'no-sec-scan'.");
    });

    const skipLabelToggle = screen.getByLabelText("Skip labeled pull requests for acme/skip-repo");
    await waitFor(() => expect(skipLabelToggle).not.toBeDisabled());
    fireEvent.click(skipLabelToggle);

    await waitFor(() => {
      expect(updateRepositoryScanSkipSettingsMock).toHaveBeenCalledWith("repo-skip", {
        skipLabelEnabled: false,
      });
      expect(toastSuccessMock).toHaveBeenCalledWith("Label-based PR skipping disabled.");
    });

    updateRepositoryCommentOnCleanMock.mockResolvedValueOnce({
      success: true,
      commentOnClean: false,
    });
    const commentOnCleanToggle = screen.getByLabelText("Comment on clean scans for acme/skip-repo");
    fireEvent.click(commentOnCleanToggle);

    await waitFor(() => {
      expect(updateRepositoryCommentOnCleanMock).toHaveBeenCalledWith("repo-skip", false);
      expect(toastSuccessMock).toHaveBeenCalledWith(
        "Clean scan PR comments disabled (Check Run only).",
      );
    });
  });

  it("disables draft PR skip switch when locked by administrator baseline settings", () => {
    render(
      <SettingsClient
        initialWebhookUrl=""
        initialVoiceAlertsEnabled={false}
        initialRepositories={[
          {
            id: "repo-locked",
            fullName: "acme/locked-repo",
            owner: "acme",
            publicBadgeEnabled: false,
            codeScanningEnabled: false,
            skipDrafts: null,
            skipLabelEnabled: true,
            skipLabel: "skip-secureflow",
            effectiveSettings: {
              gateBlockOn: { value: "CRITICAL", source: "built-in", isLocked: false },
              gateReviewOn: { value: "HIGH", source: "built-in", isLocked: false },
              minCommentConfidence: { value: "MEDIUM", source: "built-in", isLocked: false },
              includeDefaults: { value: true, source: "built-in", isLocked: false },
              skipDrafts: { value: true, source: "installation", isLocked: true },
              skipAuthors: { value: [], source: "built-in", isLocked: false },
            },
          },
        ]}
      />,
    );

    const toggle = screen.getByLabelText(
      "Skip draft pull requests for acme/locked-repo",
    ) as HTMLButtonElement;
    expect(toggle.disabled).toBe(true);
    expect(screen.getByText("Locked")).toBeDefined();
  });

  it("defaults PR comment format to detailed and allows switching to compact (#2540)", async () => {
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
      expect(toastSuccessMock).toHaveBeenCalledWith(
        "PR comments switched to compact summary mode.",
      );
    });
  });

  it("defaults display timezone to auto and saves explicit IANA selection (#2590)", async () => {
    updateTimezonePreferenceMock.mockResolvedValueOnce({
      success: true,
      timezone: "Asia/Kolkata",
    });

    render(<SettingsClient initialWebhookUrl="" initialVoiceAlertsEnabled={false} />);

    const select = screen.getByTestId("timezone-select") as HTMLSelectElement;
    expect(select.value).toBe("auto");

    fireEvent.change(select, { target: { value: "Asia/Kolkata" } });

    await waitFor(() => {
      expect(updateTimezonePreferenceMock).toHaveBeenCalledWith("Asia/Kolkata");
      expect(select.value).toBe("Asia/Kolkata");
      expect(toastSuccessMock).toHaveBeenCalledWith("Display timezone updated to Asia/Kolkata.");
    });
  });

  it("checks Slack interactive actions readiness via /api/integrations/slack/actions (#3272)", async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          endpoint: "/api/integrations/slack/actions",
          interactiveActionsEnabled: true,
          supportedActions: ["sf_dismiss_fp", "sf_assign_self", "sf_create_issue"],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    render(<SettingsClient initialWebhookUrl="" initialVoiceAlertsEnabled={false} />);

    fireEvent.click(screen.getByTestId("check-slack-interactive-btn"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith("/api/integrations/slack/actions", {
        cache: "no-store",
      });
      expect(screen.getByText("Signing Secret Ready")).toBeDefined();
      expect(toastSuccessMock).toHaveBeenCalledWith(
        "Slack interactive triage actions are enabled and ready.",
      );
    });

    vi.unstubAllGlobals();
  });
});
