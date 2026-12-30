#!/usr/bin/env tsx
/**
 * Interactive GitHub App Manifest registration helper for self-hosters (#3200).
 *
 * Launches a local loopback callback server, renders the GitHub App Manifest
 * submission form (supporting both user accounts and organizations via --org),
 * exchanges the returned manifest code for App credentials, and writes them to
 * `.env` with restrictive 0600 file permissions without logging secrets.
 */

import http from "node:http";
import path from "node:path";
import readline from "node:readline/promises";
import { randomBytes } from "node:crypto";
import { pathToFileURL } from "node:url";
import { stdin as input, stdout as output } from "node:process";
import {
  buildEnvEntriesFromConversion,
  buildGitHubAppManifest,
  buildManifestCreationUrl,
  exchangeManifestCode,
  formatManifestSetupSummary,
  loadBaseAppManifest,
  redactManifestSecrets,
  renderManifestSubmitHtml,
  verifyManifestState,
  writeEnvCredentials,
} from "../src/lib/github/app-manifest";

export interface SetupManifestCliOptions {
  appUrl: string;
  webhookUrl?: string;
  org?: string;
  githubWebUrl: string;
  githubApiUrl: string;
  envFile: string;
  manifestPath: string;
  appName?: string;
  includeCodeScanning?: boolean;
  port: number;
  ngrokPort?: number;
  help?: boolean;
}

export function parseSetupManifestArgs(
  args: readonly string[],
  env: Record<string, string | undefined> = process.env,
): SetupManifestCliOptions {
  const options: SetupManifestCliOptions = {
    appUrl: env.NEXT_PUBLIC_APP_URL || "http://localhost:9002",
    webhookUrl: env.GITHUB_WEBHOOK_URL?.trim() || undefined,
    githubWebUrl: env.GITHUB_WEB_URL || "https://github.com",
    githubApiUrl: env.GITHUB_API_URL || "https://api.github.com",
    envFile: ".env",
    manifestPath: "app-manifest.json",
    port: 0,
  };

  for (const arg of args) {
    if (arg === "--help" || arg === "-h") {
      options.help = true;
    } else if (arg === "--include-code-scanning") {
      options.includeCodeScanning = true;
    } else if (arg.startsWith("--org=")) {
      options.org = arg.slice("--org=".length);
    } else if (arg.startsWith("--url=")) {
      options.appUrl = arg.slice("--url=".length);
    } else if (arg.startsWith("--webhook-url=")) {
      const value = arg.slice("--webhook-url=".length).trim();
      if (value) options.webhookUrl = value;
    } else if (arg.startsWith("--env-file=")) {
      options.envFile = arg.slice("--env-file=".length);
    } else if (arg.startsWith("--manifest=")) {
      options.manifestPath = arg.slice("--manifest=".length);
    } else if (arg.startsWith("--name=")) {
      options.appName = arg.slice("--name=".length);
    } else if (arg.startsWith("--github-web-url=")) {
      options.githubWebUrl = arg.slice("--github-web-url=".length);
    } else if (arg.startsWith("--github-api-url=")) {
      options.githubApiUrl = arg.slice("--github-api-url=".length);
    } else if (arg.startsWith("--port=")) {
      const parsed = Number(arg.slice("--port=".length));
      if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535) {
        options.port = parsed;
      }
    } else if (arg.startsWith("--ngrok-port=")) {
      const parsed = Number(arg.slice("--ngrok-port=".length));
      if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) {
        options.ngrokPort = parsed;
      }
    }
  }

  return options;
}

function normalizeWebhookUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, "");
  const parsed = new URL(trimmed);
  if (parsed.pathname === "/" || parsed.pathname === "") {
    parsed.pathname = "/api/webhooks/github";
  }
  return parsed.toString().replace(/\/+$/, "");
}

function resolveNgrokTargetPort(options: SetupManifestCliOptions, appUrl: string): number {
  if (options.ngrokPort) return options.ngrokPort;
  try {
    const parsed = new URL(appUrl);
    if (parsed.port) return Number(parsed.port);
  } catch {
    // Ignore malformed appUrl and fall back below
  }
  return options.port > 0 ? options.port : 9002;
}

export async function resolveWebhookUrlWithNgrokPrompt(
  options: SetupManifestCliOptions,
  promptFn?: (question: string) => Promise<string>,
): Promise<string | undefined> {
  if (options.webhookUrl) {
    return normalizeWebhookUrl(options.webhookUrl);
  }

  const targetPort = resolveNgrokTargetPort(options, options.appUrl);
  console.log("");
  console.log("No --webhook-url provided. GitHub App webhooks require a public HTTPS URL.");
  console.log(`Run ngrok in another terminal:  ngrok http ${targetPort}`);

  if (!promptFn && (!input.isTTY || !output.isTTY)) {
    console.log(
      "Skipping interactive ngrok prompt (non-TTY shell); pass --webhook-url=<url> if needed.",
    );
    return undefined;
  }

  const rl = promptFn ? null : readline.createInterface({ input, output });
  try {
    const answer = promptFn
      ? await promptFn(
          `Paste your ngrok HTTPS forwarding URL (or press Enter to skip, appends /api/webhooks/github if omitted): `,
        )
      : await rl!.question(
          `Paste your ngrok HTTPS forwarding URL (or press Enter to skip, appends /api/webhooks/github if omitted): `,
        );

    const trimmed = answer.trim();
    if (!trimmed) {
      return undefined;
    }

    try {
      return normalizeWebhookUrl(trimmed);
    } catch {
      console.warn(`Ignoring invalid webhook URL "${trimmed}"; continuing without override.`);
      return undefined;
    }
  } finally {
    rl?.close();
  }
}

export async function runSetupGithubAppCli(
  argv: string[] = process.argv.slice(2),
  env: Record<string, string | undefined> = process.env,
): Promise<number> {
  const options = parseSetupManifestArgs(argv, env);

  if (options.help) {
    console.log(`SecureFlow GitHub App Manifest Setup (#3200)

Usage:
  npm run github:app:setup -- [options]

Options:
  --org=<slug>               Create the App under a GitHub organization instead of your user account
  --url=<origin>             Public URL of your SecureFlow instance (default: http://localhost:9002)
  --webhook-url=<url>        Override webhook URL (default: prompts for ngrok URL or <url>/api/webhooks/github)
  --ngrok-port=<port>        Local port to display in the ngrok instructions (default: port from --url or 9002)
  --env-file=<path>          Target env file path (default: .env, written with 0600 permissions)
  --manifest=<path>          Base manifest JSON path (default: app-manifest.json)
  --name=<app-name>          Optional GitHub App name override (default: SecureFlow)
  --include-code-scanning    Include optional security_events:write permission for SARIF uploads
  --github-web-url=<url>     GitHub web URL (default: https://github.com)
  --github-api-url=<url>     GitHub REST API URL (default: https://api.github.com)
  --port=<port>              Local loopback callback port (default: random available port)
  --help, -h                 Show help`);
    return 0;
  }

  const webhookUrl = await resolveWebhookUrlWithNgrokPrompt(options);
  const state = randomBytes(16).toString("hex");
  const baseManifest = loadBaseAppManifest(path.resolve(options.manifestPath));
  const actionUrl = buildManifestCreationUrl({
    githubWebUrl: options.githubWebUrl,
    org: options.org,
    state,
  });
  const accountLabel = options.org
    ? `organization "${options.org}"`
    : "your personal GitHub account";

  return await new Promise<number>((resolve) => {
    let resolved = false;
    const finish = (code: number) => {
      if (resolved) return;
      resolved = true;
      server.close();
      resolve(code);
    };

    const server = http.createServer(async (req, res) => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : options.port;
      const reqUrl = new URL(req.url || "/", `http://127.0.0.1:${port}`);

      if (req.method === "GET" && reqUrl.pathname === "/") {
        const manifest = buildGitHubAppManifest({
          baseManifest,
          appName: options.appName,
          appUrl: options.appUrl,
          webhookUrl,
          redirectUrl: `http://127.0.0.1:${port}/callback`,
          includeCodeScanning: options.includeCodeScanning,
        });
        const html = renderManifestSubmitHtml({ actionUrl, manifest, accountLabel });
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(html);
        return;
      }

      if (req.method === "GET" && reqUrl.pathname === "/callback") {
        const returnedState = reqUrl.searchParams.get("state");
        const code = reqUrl.searchParams.get("code");

        if (!verifyManifestState(state, returnedState) || !code) {
          res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Invalid manifest callback state or missing code.");
          console.error("Manifest callback failed: invalid state or missing code.");
          finish(1);
          return;
        }

        let capturedSecrets: string[] = [];
        try {
          const conversion = await exchangeManifestCode(code, {
            githubApiUrl: options.githubApiUrl,
          });
          capturedSecrets = [conversion.pem, conversion.webhook_secret, conversion.client_secret];
          const envEntries = buildEnvEntriesFromConversion(conversion, options.githubWebUrl);
          const envResult = writeEnvCredentials(options.envFile, envEntries);

          console.log(
            formatManifestSetupSummary({
              conversion,
              envResult,
              githubWebUrl: options.githubWebUrl,
            }),
          );

          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          res.end(
            "<h1>SecureFlow GitHub App created!</h1><p>Credentials have been saved securely to your env file. You may close this window.</p>",
          );
          finish(0);
        } catch (err) {
          const safeMsg = redactManifestSecrets(
            err instanceof Error ? err.message : String(err),
            capturedSecrets,
          );
          console.error(`Failed to complete GitHub App manifest setup: ${safeMsg}`);
          res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Manifest setup failed. Check the terminal output for details.");
          finish(1);
        }
        return;
      }

      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not found");
    });

    server.on("error", (err) => {
      console.error(
        `Unable to start local manifest callback server: ${err instanceof Error ? err.message : String(err)}`,
      );
      finish(1);
    });

    server.listen(options.port, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : options.port;
      console.log(
        `Open http://127.0.0.1:${port}/ in your browser to create the GitHub App under ${accountLabel}.`,
      );
      console.log(`Waiting for GitHub callback at http://127.0.0.1:${port}/callback ...`);
    });
  });
}

if (
  typeof process !== "undefined" &&
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  runSetupGithubAppCli().then((code) => {
    process.exit(code);
  });
}
