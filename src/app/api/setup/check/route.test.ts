import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";

const { getSessionWithGitHubTokenMock, checkGitHubSetupMock } = vi.hoisted(() => ({
  getSessionWithGitHubTokenMock: vi.fn(),
  checkGitHubSetupMock: vi.fn(),
}));

vi.mock("@/lib/github/user-access-token", () => ({
  getSessionWithGitHubToken: getSessionWithGitHubTokenMock,
}));

vi.mock("@/lib/github/setup-check", () => ({
  checkGitHubSetup: checkGitHubSetupMock,
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: (fn: unknown) => fn,
}));

import { POST, GET } from "./route";

describe("POST /api/setup/check (#2408)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("returns 401 when user is not authenticated", async () => {
    getSessionWithGitHubTokenMock.mockResolvedValue({ session: null, githubAccessToken: null });

    const req = new NextRequest("http://localhost:9002/api/setup/check", {
      method: "POST",
      body: JSON.stringify({}),
    });
    const res = await POST(req);
    expect(res.status).toBe(401);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
  });

  it("returns 400 when installationId is invalid or unknown fields are supplied", async () => {
    getSessionWithGitHubTokenMock.mockResolvedValue({
      session: { user: { id: "user-1", githubLogin: "octocat" } },
      githubAccessToken: "gho_token",
    });

    const req = new NextRequest("http://localhost:9002/api/setup/check", {
      method: "POST",
      body: JSON.stringify({ installationId: "not-a-number", extra: "bad" }),
    });
    const res = await POST(req);
    expect(res.status).toBe(400);
  });

  it("returns sanitized setup diagnostic report with no-store header", async () => {
    getSessionWithGitHubTokenMock.mockResolvedValue({
      session: { user: { id: "user-1", githubLogin: "octocat", roles: ["USER"] } },
      githubAccessToken: "gho_token",
    });

    checkGitHubSetupMock.mockResolvedValue({
      checkedAt: "2026-12-03T18:00:00.000Z",
      status: "partial",
      githubApiChecked: true,
      hasInstallation: true,
      installation: {
        id: 12345,
        accountLogin: "octocat",
        accountType: "User",
        htmlUrl: "https://github.com/settings/installations/12345",
        suspended: false,
      },
      app: {
        id: 99,
        name: "SecureFlow",
        slug: "secureflow",
        htmlUrl: "https://github.com/apps/secureflow",
      },
      settingsUrls: {
        appSettingsUrl: "https://github.com/settings/apps/secureflow/permissions",
        installationSettingsUrl: "https://github.com/settings/installations/12345",
      },
      permissions: [],
      events: [],
      envVars: [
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
      ],
      lastWebhook: {
        receivedAt: null,
        eventType: null,
        outcome: null,
        repository: null,
        deliveryId: null,
      },
      error: {
        code: "RATE_LIMITED",
        message: "GitHub API rate limit exceeded. ghp_abcdefghijklmnopqrstuvwxyz1234567890",
        rateLimited: true,
      },
      summary: {
        permissionsOk: 2,
        permissionsTotal: 3,
        eventsOk: 3,
        eventsTotal: 3,
        envOk: 1,
        envTotal: 1,
        checksPermissionMissing: true,
      },
    });

    const req = new NextRequest("http://localhost:9002/api/setup/check", {
      method: "POST",
      body: JSON.stringify({ installationId: 12345 }),
    });
    const res = await POST(req);
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");

    const json = await res.json();
    expect(json.summary.checksPermissionMissing).toBe(true);
    expect(JSON.stringify(json)).not.toContain("ghp_abcdefghijklmnopqrstuvwxyz1234567890");
    expect(checkGitHubSetupMock).toHaveBeenCalledWith({
      userId: "user-1",
      githubLogin: "octocat",
      accessToken: "gho_token",
      installationId: 12345,
      isAdmin: false,
    });
  });

  it("supports GET with optional installation_id query parameter", async () => {
    getSessionWithGitHubTokenMock.mockResolvedValue({
      session: { user: { id: "user-1", githubLogin: "octocat" } },
      githubAccessToken: null,
    });

    checkGitHubSetupMock.mockResolvedValue({
      checkedAt: "2026-12-03T18:00:00.000Z",
      status: "complete",
      githubApiChecked: true,
      hasInstallation: true,
      installation: null,
      app: null,
      settingsUrls: {
        appSettingsUrl: "https://github.com/settings/apps",
        installationSettingsUrl: "https://github.com/settings/installations",
      },
      permissions: [],
      events: [],
      envVars: [],
      lastWebhook: {
        receivedAt: null,
        eventType: null,
        outcome: null,
        repository: null,
        deliveryId: null,
      },
      error: null,
      summary: {
        permissionsOk: 3,
        permissionsTotal: 3,
        eventsOk: 3,
        eventsTotal: 3,
        envOk: 9,
        envTotal: 9,
        checksPermissionMissing: false,
      },
    });

    const req = new NextRequest("http://localhost:9002/api/setup/check?installation_id=777", {
      method: "GET",
    });
    const res = await GET(req);
    expect(res.status).toBe(200);
    expect(checkGitHubSetupMock).toHaveBeenCalledWith({
      userId: "user-1",
      githubLogin: "octocat",
      accessToken: null,
      installationId: 777,
      isAdmin: false,
    });
  });
});
