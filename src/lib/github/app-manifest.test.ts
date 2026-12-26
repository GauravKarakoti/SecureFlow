import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_REQUIRED_PERMISSIONS,
  HIGH_RISK_UNUSED_PERMISSIONS,
  auditInstallationPermissions,
} from "./permissions-audit";
import {
  ENV_FILE_MODE,
  buildEnvEntriesFromConversion,
  buildGitHubAppManifest,
  buildManifestCreationUrl,
  exchangeManifestCode,
  formatManifestSetupSummary,
  getDocumentedManifestEvents,
  loadBaseAppManifest,
  redactManifestSecrets,
  renderManifestSubmitHtml,
  verifyManifestState,
  writeEnvCredentials,
  type GitHubAppManifestConversionResponse,
} from "./app-manifest";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-manifest-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("GitHub App Manifest & Setup Flow (#3200)", () => {
  it("app-manifest.json declares only the minimal required permissions and matches docs/permissions.md", () => {
    const rootDir = path.resolve(__dirname, "../../..");
    const manifest = loadBaseAppManifest(path.join(rootDir, "app-manifest.json"));
    const permissionsDoc = fs.readFileSync(path.join(rootDir, "docs/permissions.md"), "utf8");

    // 1. Compare permissions against DEFAULT_REQUIRED_PERMISSIONS & least-privilege audit
    expect(manifest.default_permissions).toEqual(DEFAULT_REQUIRED_PERMISSIONS);

    const audit = auditInstallationPermissions(manifest.default_permissions);
    expect(audit.isValid).toBe(true);
    expect(audit.hasMissing).toBe(false);
    expect(audit.hasExtra).toBe(false);

    // Must never include high-risk permissions
    for (const risky of HIGH_RISK_UNUSED_PERMISSIONS) {
      expect(manifest.default_permissions[risky]).toBeUndefined();
    }

    // 2. Compare permissions directly against docs/permissions.md Minimal Permissions section
    const minimalStart = permissionsDoc.indexOf("## Minimal Permissions for Default Setup");
    const highRiskStart = permissionsDoc.indexOf("## High-Risk Unused Permissions");
    expect(minimalStart).toBeGreaterThan(-1);
    expect(highRiskStart).toBeGreaterThan(minimalStart);
    const minimalSection = permissionsDoc.slice(minimalStart, highRiskStart);

    for (const [perm, level] of Object.entries(manifest.default_permissions)) {
      expect(minimalSection).toContain(`\`${perm}: ${level}\``);
    }

    // 3. Compare webhook events against FEATURE_PERMISSION_REQUIREMENTS and docs/permissions.md Event Subscriptions
    const documentedEvents = getDocumentedManifestEvents();
    expect([...manifest.default_events].sort()).toEqual(documentedEvents);

    const eventsHeading = minimalSection.indexOf("3. **Event Subscriptions**");
    expect(eventsHeading).toBeGreaterThan(-1);
    const eventsSection = minimalSection.slice(eventsHeading);
    for (const evt of manifest.default_events) {
      expect(eventsSection).toContain(`\`${evt}\``);
    }
  });

  it("supports both user and organization account manifest URLs and optional GHES origins", () => {
    const userUrl = buildManifestCreationUrl({ state: "abc123" });
    expect(userUrl).toBe("https://github.com/settings/apps/new?state=abc123");

    const orgUrl = buildManifestCreationUrl({ org: "acme-security", state: "abc123" });
    expect(orgUrl).toBe(
      "https://github.com/organizations/acme-security/settings/apps/new?state=abc123",
    );

    const ghesOrgUrl = buildManifestCreationUrl({
      githubWebUrl: "https://ghe.example.com/",
      org: "platform",
      state: "xyz",
    });
    expect(ghesOrgUrl).toBe(
      "https://ghe.example.com/organizations/platform/settings/apps/new?state=xyz",
    );
  });

  it("customizes manifest URLs and optionally adds security_events when requested", () => {
    const base = loadBaseAppManifest(path.resolve(__dirname, "../../../app-manifest.json"));
    const custom = buildGitHubAppManifest({
      baseManifest: base,
      appUrl: "https://sec.example.com/",
      redirectUrl: "http://127.0.0.1:45555/callback",
      includeCodeScanning: true,
    });

    expect(custom.url).toBe("https://sec.example.com");
    expect(custom.hook_attributes.url).toBe("https://sec.example.com/api/webhooks/github");
    expect(custom.redirect_url).toBe("http://127.0.0.1:45555/callback");
    expect(custom.callback_urls).toEqual(["https://sec.example.com/api/auth/callback/github"]);
    expect(custom.default_permissions.security_events).toBe("write");
    expect(custom.default_events).toEqual([...base.default_events].sort());

    const html = renderManifestSubmitHtml({
      actionUrl: "https://github.com/organizations/acme/settings/apps/new?state=s1",
      manifest: custom,
      accountLabel: 'organization "acme"',
    });
    expect(html).toContain('method="post"');
    expect(html).toContain("organization &quot;acme&quot;");
    expect(verifyManifestState("token-abc", "token-abc")).toBe(true);
    expect(verifyManifestState("token-abc", "token-xyz")).toBe(false);
  });

  it("exchanges code via GitHub manifest API, writes .env with 0600 permissions, and never logs secrets", async () => {
    const fakePem =
      "-----BEGIN RSA PRIVATE KEY-----\nMIIE_FAKE_KEY_LINE\n-----END RSA PRIVATE KEY-----";
    const fakeWebhookSecret = "whsec_super_secret_value_999";
    const fakeClientSecret = "gho_client_secret_value_888";

    const mockFetch = vi.fn(async () => ({
      ok: true,
      status: 201,
      json: async () => ({
        id: 987654,
        slug: "secureflow-acme",
        html_url: "https://github.com/apps/secureflow-acme",
        pem: fakePem,
        webhook_secret: fakeWebhookSecret,
        client_id: "Iv1.abcdef123456",
        client_secret: fakeClientSecret,
      }),
    })) as unknown as typeof fetch;

    const conversion: GitHubAppManifestConversionResponse = await exchangeManifestCode(
      "temp-code-123",
      { fetchImpl: mockFetch },
    );

    expect(mockFetch).toHaveBeenCalledWith(
      "https://api.github.com/app-manifests/temp-code-123/conversions",
      expect.objectContaining({ method: "POST" }),
    );

    const tmpDir = createTempDir();
    const envPath = path.join(tmpDir, ".env");
    fs.writeFileSync(envPath, 'DATABASE_URL="postgres://local/db"\nGITHUB_APP_ID="old"\n', {
      mode: 0o644,
    });

    const entries = buildEnvEntriesFromConversion(conversion);
    const result = writeEnvCredentials(envPath, entries);

    expect(result.mode).toBe(ENV_FILE_MODE);
    expect(fs.statSync(envPath).mode & 0o777).toBe(0o600);

    const written = fs.readFileSync(envPath, "utf8");
    expect(written).toContain('DATABASE_URL="postgres://local/db"');
    expect(written).toContain('GITHUB_APP_ID="987654"');
    expect(written).toContain('GITHUB_APP_URL="https://github.com/apps/secureflow-acme"');
    expect(written).toContain(`GITHUB_WEBHOOK_SECRET="${fakeWebhookSecret}"`);
    expect(written).toContain(
      'GITHUB_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\\nMIIE_FAKE_KEY_LINE\\n-----END RSA PRIVATE KEY-----"',
    );

    const summary = formatManifestSetupSummary({ conversion, envResult: result });
    expect(summary).toContain("987654");
    expect(summary).toContain("GITHUB_PRIVATE_KEY=[REDACTED]");
    expect(summary).toContain("GITHUB_WEBHOOK_SECRET=[REDACTED]");
    expect(summary).not.toContain("MIIE_FAKE_KEY_LINE");
    expect(summary).not.toContain(fakeWebhookSecret);
    expect(summary).not.toContain(fakeClientSecret);

    const redacted = redactManifestSecrets(`Error: ${fakePem} and ${fakeWebhookSecret}`, [
      fakePem,
      fakeWebhookSecret,
    ]);
    expect(redacted).not.toContain("MIIE_FAKE_KEY_LINE");
    expect(redacted).not.toContain(fakeWebhookSecret);
  });
});
