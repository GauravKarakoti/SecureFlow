import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parseSetupManifestArgs, runSetupGithubAppCli } from "./setup-github-app";

const tempDirs: string[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("scripts/setup-github-app (#3200)", () => {
  it("parses user and organization flags cleanly", () => {
    const userOpts = parseSetupManifestArgs(["--url=https://sf.example.com", "--port=4123"]);
    expect(userOpts.org).toBeUndefined();
    expect(userOpts.appUrl).toBe("https://sf.example.com");
    expect(userOpts.port).toBe(4123);

    const orgOpts = parseSetupManifestArgs([
      "--org=my-org",
      "--url=https://sf.example.com",
      "--include-code-scanning",
      "--env-file=.env.local",
    ]);
    expect(orgOpts.org).toBe("my-org");
    expect(orgOpts.includeCodeScanning).toBe(true);
    expect(orgOpts.envFile).toBe(".env.local");
  });

  it("completes loopback manifest flow for an org, writes 0600 env file, and never logs secrets", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-cli-manifest-"));
    tempDirs.push(dir);
    const envFile = path.join(dir, ".env");

    const fakePem =
      "-----BEGIN RSA PRIVATE KEY-----\nSECRET_CLI_PEM_BODY\n-----END RSA PRIVATE KEY-----";
    const fakeWebhookSecret = "whsec_cli_secret_12345";
    const fakeClientSecret = "client_secret_cli_67890";

    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
      logs.push(args.map(String).join(" "));
    });
    const errs: string[] = [];
    vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => {
      errs.push(args.map(String).join(" "));
    });

    const originalFetch = global.fetch;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const target = String(url);
        if (target.includes("/app-manifests/")) {
          return {
            ok: true,
            status: 201,
            json: async () => ({
              id: 554433,
              slug: "secureflow-org",
              html_url: "https://github.com/apps/secureflow-org",
              pem: fakePem,
              webhook_secret: fakeWebhookSecret,
              client_id: "Iv1.org123",
              client_secret: fakeClientSecret,
            }),
          } as Response;
        }
        return originalFetch(url, init);
      }),
    );

    const cliPromise = runSetupGithubAppCli([
      "--org=acme-org",
      "--url=https://secureflow.acme.dev",
      `--env-file=${envFile}`,
      "--port=0",
    ]);

    // Wait briefly until the listening URL with assigned ephemeral port is logged
    await vi.waitFor(() => {
      expect(logs.some((line) => line.includes("http://127.0.0.1:"))).toBe(true);
    });

    const urlMatch = logs.join("\n").match(/http:\/\/127\.0\.0\.1:(\d+)\//);
    expect(urlMatch).not.toBeNull();
    const baseUrl = `http://127.0.0.1:${urlMatch![1]}`;

    const formRes = await originalFetch(`${baseUrl}/`);
    expect(formRes.status).toBe(200);
    const html = await formRes.text();
    expect(html).toContain("https://github.com/organizations/acme-org/settings/apps/new?state=");

    const stateMatch = html.match(/settings\/apps\/new\?state=([0-9a-f]+)/);
    expect(stateMatch).not.toBeNull();
    const state = stateMatch![1]!;

    const cbRes = await originalFetch(`${baseUrl}/callback?code=gh_code_abc&state=${state}`);
    expect(cbRes.status).toBe(200);

    const exitCode = await cliPromise;
    expect(exitCode).toBe(0);

    // Restrictive 0600 permissions enforced
    expect(fs.statSync(envFile).mode & 0o777).toBe(0o600);
    const envContent = fs.readFileSync(envFile, "utf8");
    expect(envContent).toContain('GITHUB_APP_ID="554433"');
    expect(envContent).toContain(`GITHUB_WEBHOOK_SECRET="${fakeWebhookSecret}"`);

    // Terminal logs never contain the private key or secrets
    const allTerminalOutput = [...logs, ...errs].join("\n");
    expect(allTerminalOutput).not.toContain("SECRET_CLI_PEM_BODY");
    expect(allTerminalOutput).not.toContain(fakeWebhookSecret);
    expect(allTerminalOutput).not.toContain(fakeClientSecret);
    expect(allTerminalOutput).toContain("GITHUB_PRIVATE_KEY=[REDACTED]");
    expect(allTerminalOutput).toContain("GITHUB_WEBHOOK_SECRET=[REDACTED]");
  });
});
