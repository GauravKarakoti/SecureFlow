import fs from "node:fs";
import path from "node:path";
import { timingSafeEqual } from "node:crypto";
import { DEFAULT_REQUIRED_PERMISSIONS, FEATURE_PERMISSION_REQUIREMENTS } from "./permissions-audit";

export interface GitHubAppManifest {
  name: string;
  description?: string;
  url: string;
  hook_attributes: {
    url: string;
    active: boolean;
  };
  redirect_url: string;
  setup_url?: string;
  callback_urls?: string[];
  request_oauth_on_install?: boolean;
  setup_on_update?: boolean;
  public: boolean;
  default_permissions: Record<string, "read" | "write">;
  default_events: string[];
}

export interface GitHubAppManifestConversionResponse {
  id: number;
  slug?: string;
  name?: string;
  html_url?: string;
  pem: string;
  webhook_secret: string;
  client_id: string;
  client_secret: string;
}

export interface BuildManifestOptions {
  baseManifest?: GitHubAppManifest;
  appName?: string;
  appUrl: string;
  webhookUrl?: string;
  redirectUrl: string;
  includeCodeScanning?: boolean;
  isPublic?: boolean;
}

export interface EnvUpsertResult {
  envFilePath: string;
  mode: number;
  updatedKeys: string[];
}

export const ENV_FILE_MODE = 0o600;

const UNSUPPORTED_MANIFEST_EVENTS = new Set([
  "installation",
  "installation_repositories",
  "merge_group",
]);

function sanitizeManifestEvents(events: readonly string[]): string[] {
  return Array.from(
    new Set(
      events
        .map((evt) => evt.trim())
        .filter((evt) => evt.length > 0 && !UNSUPPORTED_MANIFEST_EVENTS.has(evt)),
    ),
  ).sort();
}

/**
 * Returns the canonical list of webhook events required by `FEATURE_PERMISSION_REQUIREMENTS`,
 * excluding events that GitHub App manifest creation rejects.
 */
export function getDocumentedManifestEvents(): string[] {
  const events: string[] = [];
  for (const feat of FEATURE_PERMISSION_REQUIREMENTS) {
    for (const evt of feat.requiredEvents ?? []) {
      events.push(evt);
    }
  }
  return sanitizeManifestEvents(events);
}

/**
 * Loads `app-manifest.json` from the repository root (or a specified path).
 */
export function loadBaseAppManifest(
  manifestPath: string = path.resolve(process.cwd(), "app-manifest.json"),
): GitHubAppManifest {
  const raw = fs.readFileSync(manifestPath, "utf8");
  return JSON.parse(raw) as GitHubAppManifest;
}

function normalizeOriginUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl.trim());
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Invalid URL protocol "${parsed.protocol}"; expected http or https.`);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

/**
 * Builds a customized GitHub App Manifest payload ready to submit to GitHub's
 * App Manifest creation flow (#3200).
 */
export function buildGitHubAppManifest(options: BuildManifestOptions): GitHubAppManifest {
  const base = options.baseManifest ?? {
    name: "SecureFlow",
    description:
      "AI-assisted pull request security scanner and policy gate for secrets, vulnerabilities, and misconfigurations.",
    url: "http://localhost:9002",
    hook_attributes: { url: "http://localhost:9002/api/webhooks/github", active: true },
    redirect_url: options.redirectUrl,
    public: false,
    default_permissions: { ...DEFAULT_REQUIRED_PERMISSIONS },
    default_events: getDocumentedManifestEvents(),
  };

  const appOrigin = normalizeOriginUrl(options.appUrl);
  const webhookUrl = options.webhookUrl
    ? normalizeOriginUrl(options.webhookUrl)
    : `${appOrigin}/api/webhooks/github`;
  const redirectUrl = normalizeOriginUrl(options.redirectUrl);

  const permissions: Record<string, "read" | "write"> = {
    ...base.default_permissions,
    ...(options.includeCodeScanning ? { security_events: "write" } : {}),
  };

  return {
    ...base,
    name: options.appName?.trim() || base.name || "SecureFlow",
    url: appOrigin,
    hook_attributes: {
      url: webhookUrl,
      active: true,
    },
    redirect_url: redirectUrl,
    setup_url: `${appOrigin}/setup`,
    callback_urls: [`${appOrigin}/api/auth/callback/github`],
    request_oauth_on_install: true,
    setup_on_update: true,
    public: Boolean(options.isPublic ?? base.public ?? false),
    default_permissions: permissions,
    default_events: sanitizeManifestEvents(base.default_events ?? []),
  };
}

/**
 * Builds the GitHub URL to initiate the App Manifest form POST for either a
 * personal user account or a GitHub organization (`--org=<slug>`).
 */
export function buildManifestCreationUrl(options: {
  githubWebUrl?: string;
  org?: string;
  state: string;
}): string {
  const webBase = normalizeOriginUrl(options.githubWebUrl || "https://github.com");
  const org = options.org?.trim();
  if (org) {
    if (!/^[a-zA-Z0-9-]+$/.test(org)) {
      throw new Error(`Invalid organization slug "${org}".`);
    }
    return `${webBase}/organizations/${encodeURIComponent(org)}/settings/apps/new?state=${encodeURIComponent(options.state)}`;
  }
  return `${webBase}/settings/apps/new?state=${encodeURIComponent(options.state)}`;
}

/**
 * Renders the self-contained HTML page served on loopback that posts the
 * manifest JSON to GitHub's App Manifest endpoint.
 */
export function renderManifestSubmitHtml(input: {
  actionUrl: string;
  manifest: GitHubAppManifest;
  accountLabel: string;
}): string {
  const escapedAction = input.actionUrl
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;");
  const escapedManifest = JSON.stringify(input.manifest)
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;");
  const escapedAccount = input.accountLabel
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");

  return `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Create SecureFlow GitHub App</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 560px; margin: 4rem auto; padding: 1.5rem;">
  <h1>Create SecureFlow GitHub App</h1>
  <p>Submitting your least-privilege GitHub App manifest to <strong>${escapedAccount}</strong>…</p>
  <form id="manifest-form" action="${escapedAction}" method="post">
    <input type="hidden" name="manifest" value="${escapedManifest}" />
    <button type="submit" style="padding: 0.6rem 1.1rem; font-size: 1rem;">Continue to GitHub</button>
  </form>
  <script>document.getElementById("manifest-form").submit();</script>
</body>
</html>`;
}

export function verifyManifestState(expected: string, received: string | null): boolean {
  if (!expected || !received) return false;
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(received, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * Exchanges GitHub's temporary `code` for the newly created App's credentials via
 * `POST /app-manifests/{code}/conversions`.
 */
export async function exchangeManifestCode(
  code: string,
  options: {
    githubApiUrl?: string;
    fetchImpl?: typeof fetch;
  } = {},
): Promise<GitHubAppManifestConversionResponse> {
  const trimmedCode = code.trim();
  if (!trimmedCode || !/^[a-zA-Z0-9._-]+$/.test(trimmedCode)) {
    throw new Error("Invalid manifest conversion code.");
  }

  const apiBase = normalizeOriginUrl(options.githubApiUrl || "https://api.github.com");
  const fetchFn = options.fetchImpl ?? fetch;
  const res = await fetchFn(
    `${apiBase}/app-manifests/${encodeURIComponent(trimmedCode)}/conversions`,
    {
      method: "POST",
      headers: {
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "SecureFlow-Manifest-Setup",
      },
    },
  );

  if (!res.ok) {
    throw new Error(`GitHub App manifest conversion failed (HTTP ${res.status}).`);
  }

  const data = (await res.json()) as Partial<GitHubAppManifestConversionResponse>;
  if (
    typeof data.id !== "number" ||
    typeof data.pem !== "string" ||
    typeof data.webhook_secret !== "string" ||
    typeof data.client_id !== "string" ||
    typeof data.client_secret !== "string"
  ) {
    throw new Error("GitHub App manifest conversion response is missing required credentials.");
  }

  return data as GitHubAppManifestConversionResponse;
}

/**
 * Formats an env value safely, escaping newlines in PEM private keys as `\n`.
 */
export function formatEnvValue(value: string): string {
  const escaped = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\r?\n/g, "\\n");
  return `"${escaped}"`;
}

/**
 * Converts a GitHub App conversion response into the `.env` variables expected by SecureFlow.
 */
export function buildEnvEntriesFromConversion(
  conversion: GitHubAppManifestConversionResponse,
  githubWebUrl: string = "https://github.com",
): Record<string, string> {
  const webBase = normalizeOriginUrl(githubWebUrl);
  const appUrl =
    conversion.html_url?.trim() ||
    (conversion.slug ? `${webBase}/apps/${conversion.slug}` : `${webBase}/apps`);

  return {
    GITHUB_APP_ID: String(conversion.id),
    GITHUB_APP_URL: appUrl,
    GITHUB_WEBHOOK_SECRET: conversion.webhook_secret,
    GITHUB_PRIVATE_KEY: conversion.pem.trim(),
    GITHUB_CLIENT_ID: conversion.client_id,
    GITHUB_CLIENT_SECRET: conversion.client_secret,
  };
}

/**
 * Upserts environment variables into `envFilePath` while enforcing restrictive
 * `0600` (`-rw-------`) file permissions so generated private keys and webhook
 * secrets are readable only by the owner (#3200).
 */
export function writeEnvCredentials(
  envFilePath: string,
  entries: Record<string, string>,
): EnvUpsertResult {
  const resolvedPath = path.resolve(envFilePath);
  fs.mkdirSync(path.dirname(resolvedPath), { recursive: true });

  const existing = fs.existsSync(resolvedPath) ? fs.readFileSync(resolvedPath, "utf8") : "";
  const lines = existing ? existing.split(/\r?\n/) : [];

  // Drop trailing empty line from split so we finish with a clean single trailing newline
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }

  const remainingKeys = new Set(Object.keys(entries));
  const updatedLines = lines.map((line) => {
    const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line);
    if (!match) return line;
    const key = match[1]!;
    if (!remainingKeys.has(key)) return line;
    remainingKeys.delete(key);
    return `${key}=${formatEnvValue(entries[key]!)}`;
  });

  for (const key of Object.keys(entries)) {
    if (remainingKeys.has(key)) {
      updatedLines.push(`${key}=${formatEnvValue(entries[key]!)}`);
    }
  }

  const nextContent = `${updatedLines.join("\n")}\n`;
  fs.writeFileSync(resolvedPath, nextContent, { encoding: "utf8", mode: ENV_FILE_MODE });
  fs.chmodSync(resolvedPath, ENV_FILE_MODE);

  const actualMode = fs.statSync(resolvedPath).mode & 0o777;
  return {
    envFilePath: resolvedPath,
    mode: actualMode,
    updatedKeys: Object.keys(entries),
  };
}

/**
 * Redacts private keys, webhook secrets, client secrets, and tokens from any
 * terminal log output or error message (#3200).
 */
export function redactManifestSecrets(
  text: string,
  secrets: readonly (string | undefined | null)[] = [],
): string {
  let out = String(text || "");
  out = out.replace(
    /-----BEGIN [A-Z0-9 _-]+-----[\s\S]*?-----END [A-Z0-9 _-]+-----/g,
    "[REDACTED_PRIVATE_KEY]",
  );
  for (const secret of secrets) {
    if (typeof secret !== "string" || secret.length < 4) continue;
    out = out.split(secret).join("[REDACTED]");
    const escaped = secret.replace(/\r?\n/g, "\\n");
    if (escaped !== secret) {
      out = out.split(escaped).join("[REDACTED]");
    }
  }
  return out;
}

/**
 * Formats a safe terminal summary that never includes private keys, webhook
 * secrets, or OAuth client secrets.
 */
export function formatManifestSetupSummary(input: {
  conversion: GitHubAppManifestConversionResponse;
  envResult: EnvUpsertResult;
  githubWebUrl?: string;
}): string {
  const entries = buildEnvEntriesFromConversion(input.conversion, input.githubWebUrl);
  const lines = [
    "GitHub App created via manifest flow.",
    `  App ID:      ${entries.GITHUB_APP_ID}`,
    `  App URL:     ${entries.GITHUB_APP_URL}`,
    `  Client ID:   ${entries.GITHUB_CLIENT_ID}`,
    `  Env File:    ${input.envResult.envFilePath} (mode 0${input.envResult.mode.toString(8)})`,
    "  Secrets written safely (never printed to terminal):",
    "    - GITHUB_PRIVATE_KEY=[REDACTED]",
    "    - GITHUB_WEBHOOK_SECRET=[REDACTED]",
    "    - GITHUB_CLIENT_SECRET=[REDACTED]",
  ];
  return lines.join("\n");
}
