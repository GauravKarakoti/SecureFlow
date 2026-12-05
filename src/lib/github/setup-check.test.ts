import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  checkGitHubSetup,
  verifySetupEnvironment,
  sanitizeSetupErrorMessage,
  getLastWebhookForInstallation,
} from "./setup-check";

const SAMPLE_PEM =
  "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCtestsecretvalue123\n-----END PRIVATE KEY-----";

function makeCompleteEnv(overrides: Record<string, string | undefined> = {}) {
  return {
    NODE_ENV: "test",
    GITHUB_APP_ID: "424242",
    GITHUB_PRIVATE_KEY: SAMPLE_PEM,
    GITHUB_WEBHOOK_SECRET: "super-secret-webhook-value-999",
    GITHUB_CLIENT_ID: "Iv1.clientid123",
    GITHUB_CLIENT_SECRET: "super-secret-oauth-client-888",
    AUTH_SECRET: "super-secret-auth-777",
    DATABASE_URL: "postgresql://user:dbsecretpass123@localhost:5432/secureflow",
    GROQ_API_KEY: "gsk_supersecretgroqkey123456",
    NEXT_PUBLIC_APP_URL: "https://secureflow.example.com",
    ...overrides,
  };
}

function makeMockDb(options?: {
  repos?: Array<{ fullName: string; owner: string }>;
  lastDelivery?: {
    createdAt: Date;
    eventType: string;
    outcome: string;
    repository: string | null;
    deliveryId: string;
  } | null;
  lastWebhookEvent?: {
    createdAt: Date;
    deliveryId: string;
    processedAt: Date | null;
    repository?: { fullName: string } | null;
  } | null;
}) {
  return {
    repository: {
      findMany: vi
        .fn()
        .mockResolvedValue(options?.repos ?? [{ fullName: "acme/web", owner: "acme" }]),
    },
    webhookDelivery: {
      findFirst: vi.fn().mockResolvedValue(options?.lastDelivery ?? null),
    },
    webhookEvent: {
      findFirst: vi.fn().mockResolvedValue(options?.lastWebhookEvent ?? null),
    },
  };
}

describe("GitHub Setup Check (#2408)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("reports complete setup when installation has all required permissions, events, and env vars", async () => {
    const webhookTime = new Date("2026-12-03T18:00:00.000Z");
    const db = makeMockDb({
      lastDelivery: {
        createdAt: webhookTime,
        eventType: "pull_request",
        outcome: "queued",
        repository: "acme/web",
        deliveryId: "deliv-100",
      },
    });

    const mockAppClient = {
      octokit: {
        rest: {
          apps: {
            getAuthenticated: vi.fn().mockResolvedValue({
              data: {
                id: 424242,
                name: "SecureFlow",
                slug: "secureflow-scanner",
                html_url: "https://github.com/apps/secureflow-scanner",
                permissions: {
                  contents: "read",
                  pull_requests: "write",
                  checks: "write",
                },
                events: ["pull_request", "installation", "installation_repositories"],
              },
            }),
            getUserInstallation: vi.fn().mockResolvedValue({
              data: {
                id: 98765,
                app_slug: "secureflow-scanner",
                html_url: "https://github.com/settings/installations/98765",
                account: { login: "octocat", type: "User" },
                permissions: {
                  contents: "read",
                  pull_requests: "write",
                  checks: "write",
                },
                events: ["pull_request", "installation", "installation_repositories"],
                suspended_at: null,
              },
            }),
          },
        },
      },
    };

    const env = makeCompleteEnv();
    const report = await checkGitHubSetup({
      userId: "user-1",
      githubLogin: "octocat",
      appClient: mockAppClient,
      db,
      env,
    });

    expect(report.status).toBe("complete");
    expect(report.githubApiChecked).toBe(true);
    expect(report.hasInstallation).toBe(true);
    expect(report.installation?.id).toBe(98765);
    expect(report.permissions.every((p) => p.status === "OK")).toBe(true);
    expect(report.events.every((e) => e.status === "OK")).toBe(true);
    expect(report.envVars.every((v) => v.status === "OK")).toBe(true);
    expect(report.summary.checksPermissionMissing).toBe(false);
    expect(report.lastWebhook.receivedAt).toBe(webhookTime.toISOString());
    expect(report.lastWebhook.eventType).toBe("pull_request");

    // Secrets and private keys must never appear in serialized report
    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain("testsecretvalue123");
    expect(serialized).not.toContain("BEGIN PRIVATE KEY");
    expect(serialized).not.toContain("super-secret-webhook-value-999");
    expect(serialized).not.toContain("super-secret-oauth-client-888");
    expect(serialized).not.toContain("super-secret-auth-777");
    expect(serialized).not.toContain("dbsecretpass123");
    expect(serialized).not.toContain("gsk_supersecretgroqkey123456");
  });

  it("reports partial setup with missing Checks (write) permission and missing webhook events specifically", async () => {
    const db = makeMockDb();

    const mockAppClient = {
      octokit: {
        rest: {
          apps: {
            getAuthenticated: vi.fn().mockResolvedValue({
              data: {
                id: 424242,
                name: "SecureFlow",
                slug: "secureflow-scanner",
                html_url: "https://github.com/apps/secureflow-scanner",
                permissions: {
                  contents: "read",
                  pull_requests: "write",
                  checks: "write",
                },
                events: ["pull_request", "installation"],
              },
            }),
            getUserInstallation: vi.fn().mockResolvedValue({
              data: {
                id: 55501,
                app_slug: "secureflow-scanner",
                html_url: "https://github.com/organizations/acme/settings/installations/55501",
                account: { login: "acme", type: "Organization" },
                // Checks only granted 'read' instead of 'write' (read & write)
                permissions: {
                  contents: "read",
                  pull_requests: "write",
                  checks: "read",
                },
                // Missing installation_repositories
                events: ["pull_request", "installation"],
                suspended_at: null,
              },
            }),
          },
        },
      },
    };

    const report = await checkGitHubSetup({
      userId: "user-1",
      githubLogin: "octocat",
      appClient: mockAppClient,
      db,
      env: makeCompleteEnv(),
    });

    expect(report.status).toBe("partial");
    expect(report.githubApiChecked).toBe(true);
    expect(report.hasInstallation).toBe(true);
    expect(report.summary.checksPermissionMissing).toBe(true);

    const checksPerm = report.permissions.find((p) => p.key === "checks")!;
    expect(checksPerm.status).toBe("Missing");
    expect(checksPerm.granted).toBe("read");
    expect(checksPerm.detail).toContain("Checks permission");
    expect(checksPerm.detail).toContain("Read & write");
    expect(checksPerm.fixUrl).toBe(
      "https://github.com/organizations/acme/settings/installations/55501",
    );

    const contentsPerm = report.permissions.find((p) => p.key === "contents")!;
    expect(contentsPerm.status).toBe("OK");

    const prPerm = report.permissions.find((p) => p.key === "pull_requests")!;
    expect(prPerm.status).toBe("OK");

    const missingEvent = report.events.find((e) => e.event === "installation_repositories")!;
    expect(missingEvent.status).toBe("Missing");
    expect(missingEvent.fixUrl).toBe(
      "https://github.com/settings/apps/secureflow-scanner/permissions",
    );
  });

  it("reports missing Checks permission when checks key is completely absent", async () => {
    const db = makeMockDb();
    const mockAppClient = {
      octokit: {
        rest: {
          apps: {
            getAuthenticated: vi.fn().mockResolvedValue({
              data: {
                id: 424242,
                slug: "secureflow",
                permissions: { contents: "read", pull_requests: "write" },
                events: ["pull_request", "installation", "installation_repositories"],
              },
            }),
            getUserInstallation: vi.fn().mockResolvedValue({
              data: {
                id: 777,
                app_slug: "secureflow",
                html_url: "https://github.com/settings/installations/777",
                account: { login: "octocat" },
                permissions: { contents: "read", pull_requests: "write" },
                events: ["pull_request", "installation", "installation_repositories"],
              },
            }),
          },
        },
      },
    };

    const report = await checkGitHubSetup({
      userId: "user-1",
      githubLogin: "octocat",
      appClient: mockAppClient,
      db,
      env: makeCompleteEnv(),
    });

    const checksPerm = report.permissions.find((p) => p.key === "checks")!;
    expect(checksPerm.status).toBe("Missing");
    expect(checksPerm.granted).toBeNull();
    expect(checksPerm.detail).toContain("Checks permission is missing");
    expect(checksPerm.fixUrl).toBe("https://github.com/settings/apps/secureflow/permissions");
    expect(report.summary.checksPermissionMissing).toBe(true);
  });

  it("handles GitHub API rate limits (403 / 429) gracefully without exposing secrets", async () => {
    const db = makeMockDb();
    const rateLimitError = Object.assign(new Error("API rate limit exceeded for app"), {
      status: 403,
      response: {
        status: 403,
        headers: {
          "x-ratelimit-remaining": "0",
          "x-ratelimit-reset": "1800000000",
        },
      },
    });

    const mockAppClient = {
      octokit: {
        rest: {
          apps: {
            getAuthenticated: vi.fn().mockRejectedValue(rateLimitError),
          },
        },
      },
    };

    const report = await checkGitHubSetup({
      userId: "user-1",
      githubLogin: "octocat",
      appClient: mockAppClient,
      db,
      env: makeCompleteEnv(),
    });

    expect(report.status).toBe("rate_limited");
    expect(report.githubApiChecked).toBe(false);
    expect(report.error?.code).toBe("RATE_LIMITED");
    expect(report.error?.rateLimited).toBe(true);
    expect(report.error?.resetAt).toBe(new Date(1800000000 * 1000).toISOString());
    expect(report.envVars.length).toBeGreaterThan(0);
  });

  it("handles Octokit API failures gracefully and sanitizes any leaked PEM or secret strings", async () => {
    const db = makeMockDb();
    const env = makeCompleteEnv();
    const leakyErr = Object.assign(
      new Error(
        `Signing failed for key ${SAMPLE_PEM} with token ghs_secret1234567890 and webhook ${env.GITHUB_WEBHOOK_SECRET}`,
      ),
      { status: 500 },
    );

    const mockAppClient = {
      octokit: {
        rest: {
          apps: {
            getAuthenticated: vi.fn().mockRejectedValue(leakyErr),
          },
        },
      },
    };

    const report = await checkGitHubSetup({
      userId: "user-1",
      githubLogin: "octocat",
      appClient: mockAppClient,
      db,
      env,
    });

    expect(report.status).toBe("failed");
    expect(report.githubApiChecked).toBe(false);
    expect(report.error?.code).toBe("API_ERROR");
    expect(report.error?.message).not.toContain("testsecretvalue123");
    expect(report.error?.message).not.toContain("BEGIN PRIVATE KEY");
    expect(report.error?.message).not.toContain("ghs_secret1234567890");
    expect(report.error?.message).not.toContain("super-secret-webhook-value-999");
  });

  it("handles missing GitHub App credentials cleanly as unconfigured", async () => {
    const db = makeMockDb();
    const env = makeCompleteEnv({
      GITHUB_APP_ID: "",
      GITHUB_PRIVATE_KEY: undefined,
      GITHUB_WEBHOOK_SECRET: undefined,
    });

    const report = await checkGitHubSetup({
      userId: "user-1",
      githubLogin: "octocat",
      db,
      env,
    });

    expect(report.status).toBe("unconfigured");
    expect(report.githubApiChecked).toBe(false);
    expect(report.error?.code).toBe("UNCONFIGURED");

    const appIdEnv = report.envVars.find((v) => v.key === "GITHUB_APP_ID")!;
    const keyEnv = report.envVars.find((v) => v.key === "GITHUB_PRIVATE_KEY")!;
    const webhookEnv = report.envVars.find((v) => v.key === "GITHUB_WEBHOOK_SECRET")!;
    expect(appIdEnv.status).toBe("Missing");
    expect(keyEnv.status).toBe("Missing");
    expect(webhookEnv.status).toBe("Missing");
  });

  it("verifySetupEnvironment validates _FILE secrets and PEM markers without returning values", () => {
    const envChecks = verifySetupEnvironment({
      GITHUB_APP_ID: "99",
      GITHUB_PRIVATE_KEY: "not-a-valid-pem",
      GITHUB_WEBHOOK_SECRET_FILE: "/run/secrets/github_webhook_secret",
      GROQ_API_KEY: "gsk_abc123456",
    });

    const privateKeyCheck = envChecks.find((c) => c.key === "GITHUB_PRIVATE_KEY")!;
    expect(privateKeyCheck.present).toBe(true);
    expect(privateKeyCheck.validFormat).toBe(false);
    expect(privateKeyCheck.status).toBe("Missing");

    const webhookCheck = envChecks.find((c) => c.key === "GITHUB_WEBHOOK_SECRET")!;
    expect(webhookCheck.present).toBe(true);
    expect(webhookCheck.source).toBe("file");
    expect(webhookCheck.status).toBe("OK");

    const serialized = JSON.stringify(envChecks);
    expect(serialized).not.toContain("not-a-valid-pem");
    expect(serialized).not.toContain("gsk_abc123456");
    expect(serialized).not.toContain("/run/secrets/github_webhook_secret");
  });

  it("sanitizeSetupErrorMessage strips PEMs, credentials in URLs, and bearer tokens", () => {
    const cleaned = sanitizeSetupErrorMessage(
      `Bearer secret.jwt.token https://user:mypassword@proxy.local ${SAMPLE_PEM}`,
      makeCompleteEnv(),
    );
    expect(cleaned).not.toContain("secret.jwt.token");
    expect(cleaned).not.toContain("mypassword");
    expect(cleaned).not.toContain("testsecretvalue123");
  });

  it("getLastWebhookForInstallation picks latest timestamp between WebhookDelivery and WebhookEvent", async () => {
    const olderDelivery = new Date("2026-12-03T10:00:00.000Z");
    const newerEvent = new Date("2026-12-03T12:30:00.000Z");
    const db = makeMockDb({
      lastDelivery: {
        createdAt: olderDelivery,
        eventType: "installation",
        outcome: "queued",
        repository: null,
        deliveryId: "del-1",
      },
      lastWebhookEvent: {
        createdAt: newerEvent,
        deliveryId: "del-2",
        processedAt: newerEvent,
        repository: { fullName: "acme/web" },
      },
    });

    const info = await getLastWebhookForInstallation({
      db,
      installationId: 12345,
      userId: "user-1",
      repoFullNames: ["acme/web"],
    });

    expect(info.receivedAt).toBe(newerEvent.toISOString());
    expect(info.repository).toBe("acme/web");
    expect(info.deliveryId).toBe("del-2");
  });
});
