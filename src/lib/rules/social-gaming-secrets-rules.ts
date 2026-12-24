/**
 * Deterministic Social & Gaming Platform App Secret Rules (#3067)
 *
 * Detects leaked application secrets and API keys across major social and gaming platforms
 * while ignoring public client IDs and application IDs:
 *  1. Facebook App Secrets (`SEC_SOCIAL_FACEBOOK_APP_SECRET`; ignores `FACEBOOK_APP_ID` / `FB_APP_ID`)
 *  2. X (Twitter) API Keys/Secrets & Bearer Tokens (`SEC_SOCIAL_X_API_CREDENTIALS`; ignores `CLIENT_ID`)
 *  3. LinkedIn Client Secrets (`SEC_SOCIAL_LINKEDIN_CLIENT_SECRET`; ignores `LINKEDIN_CLIENT_ID`)
 *  4. Twitch Client Secrets (`SEC_GAMING_TWITCH_CLIENT_SECRET`; ignores `TWITCH_CLIENT_ID`)
 *  5. Steam Web API Keys (`SEC_GAMING_STEAM_API_KEY`; ignores `STEAM_APP_ID` / `STEAM_ID`)
 *  6. Discord OAuth Client Secrets (`SEC_SOCIAL_DISCORD_CLIENT_SECRET`; ignores `DISCORD_CLIENT_ID` / `APPLICATION_ID`)
 *
 * Safeguards:
 *  - Uses explicit key-name / URL / SDK context proximity where raw formats are ambiguous.
 *  - Names the platform, includes direct revocation URLs and rotation steps,
 *    and masks secret values everywhere.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const SOCIAL_GAMING_RULE_IDS = {
  FACEBOOK_APP_SECRET: "SEC_SOCIAL_FACEBOOK_APP_SECRET",
  X_API_CREDENTIALS: "SEC_SOCIAL_X_API_CREDENTIALS",
  LINKEDIN_CLIENT_SECRET: "SEC_SOCIAL_LINKEDIN_CLIENT_SECRET",
  TWITCH_CLIENT_SECRET: "SEC_GAMING_TWITCH_CLIENT_SECRET",
  STEAM_API_KEY: "SEC_GAMING_STEAM_API_KEY",
  DISCORD_CLIENT_SECRET: "SEC_SOCIAL_DISCORD_CLIENT_SECRET",
} as const;

export type SocialGamingRuleId =
  (typeof SOCIAL_GAMING_RULE_IDS)[keyof typeof SOCIAL_GAMING_RULE_IDS];

export interface SocialGamingRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

export const SOCIAL_GAMING_REVOCATION_URLS: Record<SocialGamingRuleId, string> = {
  [SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET]:
    "https://developers.facebook.com/apps/",
  [SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS]:
    "https://developer.x.com/en/portal/projects-and-apps",
  [SOCIAL_GAMING_RULE_IDS.LINKEDIN_CLIENT_SECRET]:
    "https://www.linkedin.com/developers/apps",
  [SOCIAL_GAMING_RULE_IDS.TWITCH_CLIENT_SECRET]:
    "https://dev.twitch.tv/console/apps",
  [SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY]:
    "https://steamcommunity.com/dev/apikey",
  [SOCIAL_GAMING_RULE_IDS.DISCORD_CLIENT_SECRET]:
    "https://discord.com/developers/applications",
};

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

interface PlatformMeta {
  ruleId: SocialGamingRuleId;
  platform: string;
  secretLabel: string;
  severity: Severity;
  revocationUrl: string;
  remediation: string;
}

const PLATFORM_META: Record<SocialGamingRuleId, PlatformMeta> = {
  [SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET]: {
    ruleId: SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET,
    platform: "Facebook",
    secretLabel: "Facebook App Secret",
    severity: "HIGH",
    revocationUrl: SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET],
    remediation: [
      `1. Reset the Facebook App Secret immediately in Meta App Dashboard -> Settings -> Basic: ${SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET]}`,
      "2. Keep only `FACEBOOK_APP_ID` (`NEXT_PUBLIC_*`) public; inject `FACEBOOK_APP_SECRET` solely on trusted backend servers.",
      "3. Review `appsecret_proof` enforcement and invalidate compromised OAuth access tokens.",
    ].join("\n"),
  },
  [SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS]: {
    ruleId: SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS,
    platform: "X (Twitter)",
    secretLabel: "X (Twitter) API Key Secret / Bearer Token",
    severity: "HIGH",
    revocationUrl: SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS],
    remediation: [
      `1. Regenerate Consumer Keys, Access Token Secrets, or OAuth 2.0 Bearer Tokens immediately in the X Developer Portal: ${SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS]}`,
      "2. Move secrets to runtime environment variables and leave only public `CLIENT_ID` values in client configuration.",
      "3. Audit recent API v2 calls, app rate-limit usage, and connected user OAuth authorizations.",
    ].join("\n"),
  },
  [SOCIAL_GAMING_RULE_IDS.LINKEDIN_CLIENT_SECRET]: {
    ruleId: SOCIAL_GAMING_RULE_IDS.LINKEDIN_CLIENT_SECRET,
    platform: "LinkedIn",
    secretLabel: "LinkedIn OAuth Client Secret",
    severity: "HIGH",
    revocationUrl: SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.LINKEDIN_CLIENT_SECRET],
    remediation: [
      `1. Generate a new Primary Client Secret and delete the compromised secret in LinkedIn Developer Portal -> Auth: ${SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.LINKEDIN_CLIENT_SECRET]}`,
      "2. Store `LINKEDIN_CLIENT_SECRET` only in backend secret management; keep only `LINKEDIN_CLIENT_ID` public.",
      "3. Audit active OAuth redirect URIs and token exchange logs.",
    ].join("\n"),
  },
  [SOCIAL_GAMING_RULE_IDS.TWITCH_CLIENT_SECRET]: {
    ruleId: SOCIAL_GAMING_RULE_IDS.TWITCH_CLIENT_SECRET,
    platform: "Twitch",
    secretLabel: "Twitch OAuth Client Secret",
    severity: "HIGH",
    revocationUrl: SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.TWITCH_CLIENT_SECRET],
    remediation: [
      `1. Click 'New Secret' immediately in the Twitch Developer Console to invalidate the leaked secret: ${SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.TWITCH_CLIENT_SECRET]}`,
      "2. Store `TWITCH_CLIENT_SECRET` server-side and use PKCE / Implicit flow with only `TWITCH_CLIENT_ID` for browser apps.",
      "3. Review EventSub webhook subscriptions and chat bot authorizations.",
    ].join("\n"),
  },
  [SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY]: {
    ruleId: SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY,
    platform: "Steam",
    secretLabel: "Steam Web API Key",
    severity: "HIGH",
    revocationUrl: SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY],
    remediation: [
      `1. Revoke the leaked Steam Web API Key immediately at: ${SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY]} (or Publisher Web API Key settings for Steamworks).`,
      "2. Proxy Steam Web API requests through a backend service so `STEAM_API_KEY` never ships to clients.",
      "3. Audit recent Steam market/inventory/auth API requests.",
    ].join("\n"),
  },
  [SOCIAL_GAMING_RULE_IDS.DISCORD_CLIENT_SECRET]: {
    ruleId: SOCIAL_GAMING_RULE_IDS.DISCORD_CLIENT_SECRET,
    platform: "Discord",
    secretLabel: "Discord OAuth Client Secret",
    severity: "HIGH",
    revocationUrl: SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.DISCORD_CLIENT_SECRET],
    remediation: [
      `1. Reset the OAuth2 Client Secret immediately in Discord Developer Portal -> OAuth2: ${SOCIAL_GAMING_REVOCATION_URLS[SOCIAL_GAMING_RULE_IDS.DISCORD_CLIENT_SECRET]}`,
      "2. Keep only `DISCORD_CLIENT_ID` / `DISCORD_APPLICATION_ID` in client configuration; keep `DISCORD_CLIENT_SECRET` strictly server-side.",
      "3. Audit configured OAuth2 redirect URLs and bot/webhook permissions.",
    ].join("\n"),
  },
};

const GENERIC_PLACEHOLDER_RE =
  /^(?:your[_-][A-Za-z0-9_-]*|placeholder[A-Za-z0-9_-]*|dummy[A-Za-z0-9_-]*|example[A-Za-z0-9_-]*|sample[A-Za-z0-9_-]*|changeme[A-Za-z0-9_-]*|replace[_-]me[A-Za-z0-9_-]*|test[_-](?:api[_-]?)?(?:key|secret|token|pass)[A-Za-z0-9_-]*|fake[A-Za-z0-9_-]*|mock[A-Za-z0-9_-]*|redacted|masked|omitted|hidden|none|null|undefined|\$\{[^}]+\}|\$\([^)]+\)|%[A-Z0-9_]+%|\$[A-Z_][A-Z0-9_]*$|<[^>\r\n]+>|process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv)/i;

// 1. Facebook App Secret
const FACEBOOK_CTX_RE = /\b(?:facebook|fb_app|graph\.facebook\.com|passport-facebook|FACEBOOK_)\b/i;
const FACEBOOK_EXPLICIT_RE =
  /\b((?:FACEBOOK|FB)_(?:APP_)?SECRET|facebookAppSecret|fbAppSecret)\b["']?[ \t]*[:=][ \t]*["']?([a-f0-9]{32}|[A-Za-z0-9_-]{24,80})["']?/gi;
const FACEBOOK_CTX_PROP_RE =
  /\b(appSecret|clientSecret|client_secret)\b["']?[ \t]*:[ \t]*["']([a-f0-9]{32}|[A-Za-z0-9_-]{24,80})["']/gi;

// 2. X (Twitter) API Credentials & Bearer Tokens
const X_TWITTER_CTX_RE =
  /\b(?:twitter|api\.twitter\.com|api\.x\.com|twitter-api-v2|tweepy|TWITTER_|X_API_|X_BEARER_)\b/i;
const X_EXPLICIT_SECRET_RE =
  /\b((?:TWITTER|X)_(?:API_SECRET(?:_KEY)?|CONSUMER_SECRET|ACCESS_TOKEN_SECRET|BEARER_TOKEN|CLIENT_SECRET)|twitter(?:ApiSecret|ConsumerSecret|BearerToken)|xBearerToken)\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9%+/=_-]{24,180})["']?/gi;
const X_BEARER_FORMAT_RE = /\b(A{10,30}[B-Za-z0-9%_-][A-Za-z0-9%_-]{23,160})\b/g;
const X_CTX_PROP_RE =
  /\b(consumer_secret|consumerSecret|apiSecret|appSecret|access_token_secret|bearerToken)\b["']?[ \t]*:[ \t]*["']([A-Za-z0-9%+/=_-]{24,180})["']/gi;

// 3. LinkedIn Client Secrets
const LINKEDIN_CTX_RE =
  /\b(?:linkedin|api\.linkedin\.com|www\.linkedin\.com\/oauth|passport-linkedin|LINKEDIN_)\b/i;
const LINKEDIN_EXPLICIT_RE =
  /\b(LINKEDIN_(?:CLIENT_SECRET|SECRET)|linkedin(?:ClientSecret|Secret))\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9+/=_-]{14,128})["']?/gi;
const LINKEDIN_CTX_PROP_RE =
  /\b(clientSecret|client_secret)\b["']?[ \t]*:[ \t]*["']([A-Za-z0-9+/=_-]{16,128})["']/gi;

// 4. Twitch Client Secrets
const TWITCH_CTX_RE = /\b(?:twitch|id\.twitch\.tv|api\.twitch\.tv|tmi\.js|TWITCH_)\b/i;
const TWITCH_EXPLICIT_RE =
  /\b(TWITCH_(?:CLIENT_SECRET|APP_SECRET|OAUTH_TOKEN)|twitch(?:ClientSecret|AppSecret))\b["']?[ \t]*[:=][ \t]*["']?([a-z0-9]{24,64}|oauth:[a-z0-9]{24,64}|[A-Za-z0-9_-]{24,80})["']?/gi;
const TWITCH_CTX_PROP_RE =
  /\b(clientSecret|client_secret)\b["']?[ \t]*:[ \t]*["']([a-z0-9]{24,64}|[A-Za-z0-9_-]{24,80})["']/gi;

// 5. Steam Web API Keys
const STEAM_CTX_RE =
  /\b(?:steampowered\.com|steam-api\.com|steamid|steamworks|STEAM_(?:API|WEB)|STEAMWORKS_)\b/i;
const STEAM_EXPLICIT_RE =
  /\b(STEAM_(?:WEB_)?API_KEY|STEAMWORKS_(?:WEB_)?API_KEY|STEAM_KEY|steam(?:Web)?ApiKey)\b["']?[ \t]*[:=][ \t]*["']?([A-F0-9]{32}|[A-Za-z0-9_-]{28,64})["']?/gi;
const STEAM_QUERY_KEY_RE = /[?&]key=([A-F0-9]{32})/g;
const STEAM_CTX_PROP_RE = /\b(apiKey|webApiKey|key)\b["']?[ \t]*:[ \t]*["']([A-F0-9]{32})["']/g;

// 6. Discord OAuth Client Secrets
const DISCORD_CTX_RE = /\b(?:discord|discord\.com\/api|discordapp\.com|passport-discord|DISCORD_)\b/i;
const DISCORD_EXPLICIT_RE =
  /\b(DISCORD_(?:CLIENT_SECRET|OAUTH_SECRET)|discord(?:ClientSecret|OAuthSecret))\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9_-]{24,80})["']?/gi;
const DISCORD_CTX_PROP_RE =
  /\b(clientSecret|client_secret)\b["']?[ \t]*:[ \t]*["']([A-Za-z0-9_-]{24,80})["']/gi;

const MAX_SCAN_LINES = 4000;
const MAX_LINE_CHARS = 8192;

function extractLines(file: FileChange): AnalyzedLine[] {
  if (typeof file.content === "string" && file.content.length > 0) {
    return file.content
      .replace(/\r\n/g, "\n")
      .split("\n")
      .slice(0, MAX_SCAN_LINES)
      .map((content, idx) => ({
        number: idx + 1,
        content: content.length > MAX_LINE_CHARS ? content.slice(0, MAX_LINE_CHARS) : content,
        kind: "added" as const,
      }));
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) return [];
  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines.slice(0, MAX_SCAN_LINES).map((line) => ({
          number: line.number,
          content:
            line.content.length > MAX_LINE_CHARS
              ? line.content.slice(0, MAX_LINE_CHARS)
              : line.content,
          kind: line.kind,
        }));
      }
    } catch {
      // Fallback below
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .slice(0, MAX_SCAN_LINES)
    .map((content, idx) => ({
      number: idx + 1,
      content: content.length > MAX_LINE_CHARS ? content.slice(0, MAX_LINE_CHARS) : content,
      kind: "added" as const,
    }));
}

function stripOuterQuotes(val: string): string {
  const trimmed = val.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith("`") && trimmed.endsWith("`")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isLowEntropyRepeats(val: string): boolean {
  if (/^(.)\1{9,}$/.test(val)) return true;
  const unique = new Set(val).size;
  return val.length >= 16 && unique <= 3;
}

function isSkippableSecret(raw: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 14) return true;
  if (GENERIC_PLACEHOLDER_RE.test(trimmed)) return true;
  if (isLowEntropyRepeats(trimmed)) return true;
  if (/^(?:[xX*.-]{6,}|0{8,}|12345678\d*)$/.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

function execAll(pattern: RegExp, text: string, onMatch: (match: RegExpExecArray) => void): void {
  pattern.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = pattern.exec(text)) !== null) {
    if (m.index === pattern.lastIndex) pattern.lastIndex += 1;
    onMatch(m);
    if (!pattern.global) break;
  }
}

/**
 * Runs deterministic detectors for Facebook, X (Twitter), LinkedIn, Twitch, Steam,
 * and Discord OAuth client secrets while ignoring public Client IDs (#3067).
 */
export function runSocialGamingSecretRules(
  fileChanges: readonly FileChange[],
  options: SocialGamingRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "socialGaming",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  const emitFinding = (
    file: FileChange,
    line: AnalyzedLine,
    ruleId: SocialGamingRuleId,
    rawSecret: string,
    propLabel?: string,
  ): void => {
    if (filter.isRuleDisabled(ruleId)) return;
    const cleaned = stripOuterQuotes(rawSecret);
    if (isSkippableSecret(cleaned, customPlaceholders)) return;

    const dedupKey = `${file.filename}:${line.number}:${ruleId}:${cleaned}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);

    const meta = PLATFORM_META[ruleId];
    const maskedVal = maskSecretValue(cleaned);
    const trimmedLine = line.content.trim();
    const maskedSnippet = maskFindingText(trimmedLine.split(cleaned).join(maskedVal));
    const attrNote = propLabel ? ` (\`${propLabel}\`)` : "";

    const description = `[${meta.ruleId}] (${meta.platform} / CWE-798) Exposed ${meta.secretLabel}${attrNote} (\`${maskedVal}\`) in \`${file.filename}\` (line ${line.number}). Revoke at ${meta.revocationUrl}.\n\n${meta.remediation}`;
    const standardFp = computeFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${meta.ruleId}:${maskedVal}`,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${meta.ruleId}:${maskedVal}`,
    );

    findings.push({
      type: "Secret",
      category: "secret",
      severity: meta.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic ${meta.platform} secret rule: ${meta.ruleId}`,
      fileLocation: file.filename,
      lineStart: line.number,
      lineEnd: line.number,
      codeSnippet: maskedSnippet,
      description,
      remediation: meta.remediation,
      guidance: meta.remediation,
      cwe: "CWE-798",
      matchedSignatures: [meta.ruleId],
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
    });
  };

  for (const file of fileChanges) {
    const lines = extractLines(file);
    if (lines.length === 0) continue;

    const fileText = `${file.filename}\n${lines.map((l) => l.content).join("\n")}`;
    const hasFacebookCtx = FACEBOOK_CTX_RE.test(fileText);
    const hasXCtx = X_TWITTER_CTX_RE.test(fileText);
    const hasLinkedInCtx = LINKEDIN_CTX_RE.test(fileText);
    const hasTwitchCtx = TWITCH_CTX_RE.test(fileText);
    const hasSteamCtx = STEAM_CTX_RE.test(fileText);
    const hasDiscordCtx = DISCORD_CTX_RE.test(fileText);

    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;
      const text = line.content;
      const trimmed = text.trim();
      if (trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.startsWith("*")) continue;

      // 1. Facebook App Secret
      if (!filter.isRuleDisabled(SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET)) {
        execAll(FACEBOOK_EXPLICIT_RE, text, (m) => {
          emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET, m[2]!, m[1]!);
        });
        if (hasFacebookCtx && !hasXCtx && !hasLinkedInCtx && !hasDiscordCtx && !hasTwitchCtx) {
          execAll(FACEBOOK_CTX_PROP_RE, text, (m) => {
            emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET, m[2]!, m[1]!);
          });
        }
      }

      // 2. X (Twitter) API Credentials & Bearer Tokens
      if (!filter.isRuleDisabled(SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS)) {
        execAll(X_EXPLICIT_SECRET_RE, text, (m) => {
          emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS, m[2]!, m[1]!);
        });
        execAll(X_BEARER_FORMAT_RE, text, (m) => {
          emitFinding(
            file,
            line,
            SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS,
            m[1]!,
            "X Bearer Token",
          );
        });
        if (hasXCtx) {
          execAll(X_CTX_PROP_RE, text, (m) => {
            emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS, m[2]!, m[1]!);
          });
        }
      }

      // 3. LinkedIn Client Secret
      if (!filter.isRuleDisabled(SOCIAL_GAMING_RULE_IDS.LINKEDIN_CLIENT_SECRET)) {
        execAll(LINKEDIN_EXPLICIT_RE, text, (m) => {
          emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.LINKEDIN_CLIENT_SECRET, m[2]!, m[1]!);
        });
        if (hasLinkedInCtx && !hasFacebookCtx && !hasDiscordCtx && !hasTwitchCtx) {
          execAll(LINKEDIN_CTX_PROP_RE, text, (m) => {
            emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.LINKEDIN_CLIENT_SECRET, m[2]!, m[1]!);
          });
        }
      }

      // 4. Twitch Client Secret
      if (!filter.isRuleDisabled(SOCIAL_GAMING_RULE_IDS.TWITCH_CLIENT_SECRET)) {
        execAll(TWITCH_EXPLICIT_RE, text, (m) => {
          emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.TWITCH_CLIENT_SECRET, m[2]!, m[1]!);
        });
        if (hasTwitchCtx && !hasFacebookCtx && !hasLinkedInCtx && !hasDiscordCtx) {
          execAll(TWITCH_CTX_PROP_RE, text, (m) => {
            emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.TWITCH_CLIENT_SECRET, m[2]!, m[1]!);
          });
        }
      }

      // 5. Steam Web API Key
      if (!filter.isRuleDisabled(SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY)) {
        execAll(STEAM_EXPLICIT_RE, text, (m) => {
          emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY, m[2]!, m[1]!);
        });
        if (hasSteamCtx) {
          execAll(STEAM_QUERY_KEY_RE, text, (m) => {
            emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY, m[1]!, "Steam key param");
          });
          execAll(STEAM_CTX_PROP_RE, text, (m) => {
            emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY, m[2]!, m[1]!);
          });
        }
      }

      // 6. Discord OAuth Client Secret
      if (!filter.isRuleDisabled(SOCIAL_GAMING_RULE_IDS.DISCORD_CLIENT_SECRET)) {
        execAll(DISCORD_EXPLICIT_RE, text, (m) => {
          emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.DISCORD_CLIENT_SECRET, m[2]!, m[1]!);
        });
        if (hasDiscordCtx && !hasFacebookCtx && !hasLinkedInCtx && !hasTwitchCtx) {
          execAll(DISCORD_CTX_PROP_RE, text, (m) => {
            emitFinding(file, line, SOCIAL_GAMING_RULE_IDS.DISCORD_CLIENT_SECRET, m[2]!, m[1]!);
          });
        }
      }
    }
  }

  return findings;
}
