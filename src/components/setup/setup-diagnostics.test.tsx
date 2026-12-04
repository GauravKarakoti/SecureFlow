/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import React from "react";
import SetupDiagnosticsClient from "./setup-diagnostics";
import type {
  EnvVarCheckResult,
  LastWebhookInfo,
  SetupCheckReport,
} from "@/lib/github/setup-check-types";

vi.mock("next/link", () => ({
  default: ({
    href,
    children,
    className,
  }: {
    href: string;
    children: React.ReactNode;
    className?: string;
  }) => (
    <a href={href} className={className}>
      {children}
    </a>
  ),
}));

const initialEnvVars: EnvVarCheckResult[] = [
  {
    key: "GITHUB_APP_ID",
    label: "GitHub App ID",
    secret: false,
    present: true,
    status: "OK",
    source: "env",
    detail: "Configured (value hidden)",
  },
  {
    key: "GITHUB_PRIVATE_KEY",
    label: "GitHub App Private Key",
    secret: true,
    present: true,
    status: "OK",
    source: "env",
    validFormat: true,
    detail: "Configured (value hidden)",
  },
  {
    key: "GITHUB_WEBHOOK_SECRET",
    label: "GitHub Webhook Secret",
    secret: true,
    present: false,
    status: "Missing",
    source: "missing",
    detail: "GITHUB_WEBHOOK_SECRET is missing",
  },
];

const emptyWebhook: LastWebhookInfo = {
  receivedAt: null,
  eventType: null,
  outcome: null,
  repository: null,
  deliveryId: null,
};

describe("SetupDiagnosticsClient (#2408)", () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    global.fetch = originalFetch;
  });

  it("renders Check setup button, env checks without secret values, and empty webhook notice", () => {
    render(
      <SetupDiagnosticsClient initialEnvVars={initialEnvVars} initialLastWebhook={emptyWebhook} />,
    );

    expect(screen.getByTestId("check-setup-button")).toHaveTextContent("Check setup");
    expect(screen.getByTestId("env-status-GITHUB_APP_ID")).toHaveTextContent("OK");
    expect(screen.getByTestId("env-status-GITHUB_PRIVATE_KEY")).toHaveTextContent("OK");
    expect(screen.getByTestId("env-status-GITHUB_WEBHOOK_SECRET")).toHaveTextContent("Missing");
    expect(screen.getByTestId("last-webhook-empty")).toBeInTheDocument();
  });

  it("renders complete permissions, events, and last webhook timestamp after Check setup", async () => {
    const completeReport: SetupCheckReport = {
      checkedAt: "2026-12-03T18:00:00.000Z",
      status: "complete",
      githubApiChecked: true,
      hasInstallation: true,
      installation: {
        id: 1001,
        accountLogin: "acme",
        accountType: "Organization",
        htmlUrl: "https://github.com/organizations/acme/settings/installations/1001",
        suspended: false,
      },
      app: {
        id: 42,
        name: "SecureFlow",
        slug: "secureflow",
        htmlUrl: "https://github.com/apps/secureflow",
      },
      settingsUrls: {
        appSettingsUrl: "https://github.com/settings/apps/secureflow/permissions",
        installationSettingsUrl:
          "https://github.com/organizations/acme/settings/installations/1001",
      },
      permissions: [
        {
          key: "contents",
          label: "Contents",
          required: "read",
          requiredLabel: "Read-only",
          granted: "read",
          status: "OK",
          description: "Read repository files",
          detail: "Granted (read)",
          fixUrl: "https://github.com/organizations/acme/settings/installations/1001",
        },
        {
          key: "pull_requests",
          label: "Pull requests",
          required: "write",
          requiredLabel: "Read & write",
          granted: "write",
          status: "OK",
          description: "Read/write PRs",
          detail: "Granted (write)",
          fixUrl: "https://github.com/organizations/acme/settings/installations/1001",
        },
        {
          key: "checks",
          label: "Checks",
          required: "write",
          requiredLabel: "Read & write",
          granted: "write",
          status: "OK",
          description: "Write check runs",
          detail: "Granted (write)",
          fixUrl: "https://github.com/organizations/acme/settings/installations/1001",
        },
      ],
      events: [
        {
          event: "pull_request",
          label: "Pull request",
          status: "OK",
          description: "PR events",
          detail: "Subscribed on GitHub App",
          fixUrl: "https://github.com/settings/apps/secureflow/permissions",
        },
        {
          event: "installation",
          label: "Installation",
          status: "OK",
          description: "Installation events",
          detail: "Subscribed on GitHub App",
          fixUrl: "https://github.com/settings/apps/secureflow/permissions",
        },
        {
          event: "installation_repositories",
          label: "Installation repositories",
          status: "OK",
          description: "Installation repo events",
          detail: "Subscribed on GitHub App",
          fixUrl: "https://github.com/settings/apps/secureflow/permissions",
        },
      ],
      envVars: initialEnvVars.map((v) => ({ ...v, present: true, status: "OK" })),
      lastWebhook: {
        receivedAt: "2026-12-03T17:45:00.000Z",
        eventType: "pull_request",
        outcome: "queued",
        repository: "acme/web",
        deliveryId: "del-1",
      },
      error: null,
      summary: {
        permissionsOk: 3,
        permissionsTotal: 3,
        eventsOk: 3,
        eventsTotal: 3,
        envOk: 3,
        envTotal: 3,
        checksPermissionMissing: false,
      },
    };

    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue(completeReport),
    });

    render(
      <SetupDiagnosticsClient initialEnvVars={initialEnvVars} initialLastWebhook={emptyWebhook} />,
    );

    fireEvent.click(screen.getByTestId("check-setup-button"));

    await waitFor(() => {
      expect(screen.getByTestId("setup-summary-banner")).toHaveTextContent(/Setup Complete/i);
    });

    expect(screen.getByTestId("perm-status-contents")).toHaveTextContent("OK");
    expect(screen.getByTestId("perm-status-pull_requests")).toHaveTextContent("OK");
    expect(screen.getByTestId("perm-status-checks")).toHaveTextContent("OK");
    expect(screen.getByTestId("event-status-pull_request")).toHaveTextContent("OK");
    expect(screen.getByTestId("event-status-installation")).toHaveTextContent("OK");
    expect(screen.getByTestId("event-status-installation_repositories")).toHaveTextContent("OK");
    expect(screen.getByTestId("last-webhook-time")).toHaveTextContent("2026-12-03T17:45:00.000Z");
  });

  it("specifically highlights missing Checks permission and shows GitHub fix links on partial setup", async () => {
    const partialReport: SetupCheckReport = {
      checkedAt: "2026-12-03T18:00:00.000Z",
      status: "partial",
      githubApiChecked: true,
      hasInstallation: true,
      installation: {
        id: 2002,
        accountLogin: "acme",
        accountType: "Organization",
        htmlUrl: "https://github.com/organizations/acme/settings/installations/2002",
        suspended: false,
      },
      app: {
        id: 42,
        name: "SecureFlow",
        slug: "secureflow",
        htmlUrl: "https://github.com/apps/secureflow",
      },
      settingsUrls: {
        appSettingsUrl: "https://github.com/settings/apps/secureflow/permissions",
        installationSettingsUrl:
          "https://github.com/organizations/acme/settings/installations/2002",
      },
      permissions: [
        {
          key: "contents",
          label: "Contents",
          required: "read",
          requiredLabel: "Read-only",
          granted: "read",
          status: "OK",
          description: "Read repository files",
          detail: "Granted (read)",
          fixUrl: "https://github.com/organizations/acme/settings/installations/2002",
        },
        {
          key: "pull_requests",
          label: "Pull requests",
          required: "write",
          requiredLabel: "Read & write",
          granted: "write",
          status: "OK",
          description: "Read/write PRs",
          detail: "Granted (write)",
          fixUrl: "https://github.com/organizations/acme/settings/installations/2002",
        },
        {
          key: "checks",
          label: "Checks",
          required: "write",
          requiredLabel: "Read & write",
          granted: null,
          status: "Missing",
          description: "Write check runs",
          detail:
            "Checks permission is missing (Read & write required to post scan Check Runs on PRs).",
          fixUrl: "https://github.com/settings/apps/secureflow/permissions",
        },
      ],
      events: [
        {
          event: "pull_request",
          label: "Pull request",
          status: "OK",
          description: "PR events",
          detail: "Subscribed on GitHub App",
          fixUrl: "https://github.com/settings/apps/secureflow/permissions",
        },
        {
          event: "installation",
          label: "Installation",
          status: "OK",
          description: "Installation events",
          detail: "Subscribed on GitHub App",
          fixUrl: "https://github.com/settings/apps/secureflow/permissions",
        },
        {
          event: "installation_repositories",
          label: "Installation repositories",
          status: "Missing",
          description: "Installation repo events",
          detail: "Webhook event 'installation_repositories' is not enabled.",
          fixUrl: "https://github.com/settings/apps/secureflow/permissions",
        },
      ],
      envVars: initialEnvVars,
      lastWebhook: emptyWebhook,
      error: null,
      summary: {
        permissionsOk: 2,
        permissionsTotal: 3,
        eventsOk: 2,
        eventsTotal: 3,
        envOk: 2,
        envTotal: 3,
        checksPermissionMissing: true,
      },
    };

    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue(partialReport),
    });

    render(
      <SetupDiagnosticsClient initialEnvVars={initialEnvVars} initialLastWebhook={emptyWebhook} />,
    );

    fireEvent.click(screen.getByTestId("check-setup-button"));

    await waitFor(() => {
      expect(screen.getByTestId("checks-missing-callout")).toBeInTheDocument();
    });

    expect(screen.getByTestId("perm-status-checks")).toHaveTextContent("Missing");
    expect(screen.getByTestId("perm-fix-checks")).toHaveAttribute(
      "href",
      "https://github.com/settings/apps/secureflow/permissions",
    );
    expect(screen.getByTestId("event-status-installation_repositories")).toHaveTextContent(
      "Missing",
    );
    expect(screen.getByTestId("event-fix-installation_repositories")).toHaveAttribute(
      "href",
      "https://github.com/settings/apps/secureflow/permissions",
    );
  });

  it("handles rate limits and API errors gracefully without crashing", async () => {
    const rateLimitedReport: SetupCheckReport = {
      checkedAt: "2026-12-03T18:00:00.000Z",
      status: "rate_limited",
      githubApiChecked: false,
      hasInstallation: false,
      installation: null,
      app: null,
      settingsUrls: {
        appSettingsUrl: "https://github.com/settings/apps",
        installationSettingsUrl: "https://github.com/settings/installations",
      },
      permissions: [],
      events: [],
      envVars: initialEnvVars,
      lastWebhook: emptyWebhook,
      error: {
        code: "RATE_LIMITED",
        message: "GitHub API rate limit exceeded. Retry in 60s.",
        httpStatus: 403,
        rateLimited: true,
        retryAfterSeconds: 60,
        resetAt: "2026-12-03T18:01:00.000Z",
      },
      summary: {
        permissionsOk: 0,
        permissionsTotal: 3,
        eventsOk: 0,
        eventsTotal: 3,
        envOk: 2,
        envTotal: 3,
        checksPermissionMissing: true,
      },
    };

    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue(rateLimitedReport),
    });

    render(
      <SetupDiagnosticsClient initialEnvVars={initialEnvVars} initialLastWebhook={emptyWebhook} />,
    );

    fireEvent.click(screen.getByTestId("check-setup-button"));

    await waitFor(() => {
      expect(screen.getByTestId("setup-error-banner")).toHaveTextContent(
        /GitHub API Rate Limit Reached/i,
      );
    });

    // Server environment cards remain intact
    expect(screen.getByTestId("env-check-card")).toBeInTheDocument();
  });
});
