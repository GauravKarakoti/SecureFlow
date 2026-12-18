/**
 * Multi-channel real-time chat alerting (Slack, Discord, Microsoft Teams) (#2357).
 *
 * Capabilities:
 *  - Supports multiple configured channels per user/organization with individual
 *    minimum severity thresholds (CRITICAL, HIGH, MEDIUM, LOW).
 *  - Validates webhook URLs against strict provider host allowlists with SSRF
 *    protection (HTTPS only, no credentials, no custom ports, no private/loopback hosts).
 *  - Stores incoming webhook URLs encrypted at rest (AES-256-GCM) and masks them in UI/logs.
 *  - Posts compact scan summaries containing repository, PR link, severity counts,
 *    and the highest-severity finding (never raw code snippets or secret values).
 *  - Best-effort delivery: channel failures never block scans or PR comments, and all
 *    delivery failures (and successes) are recorded to AuditLog.
 */

import prisma from "@/lib/prisma";
import { redis } from "@/lib/queue/redis";
import {
  SEVERITY_ORDER,
  countBySeverity,
  isAtLeast,
  parseSeverity,
  type Severity,
} from "@/lib/severity";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { getGitHubWebUrl } from "@/lib/github/app-auth";
import {
  dispatchOutboundWebhook,
  OutboundDeliveryError,
  resolveDispatchConfig,
  type DispatchConfig,
} from "@/lib/queue/outbound-dispatch";
import {
  assertChatWebhookUrl,
  decryptWebhookUrl,
  encryptWebhookUrl,
  maskWebhookUrl,
  delayMs,
} from "./chat-webhook";
import { ALLOWED_TEAMS_HOST_SUFFIXES, assertTeamsWebhookUrl } from "./teams";
import {
  TELEGRAM_API_HOST,
  assertTelegramEndpointUrl,
  buildTelegramAlertPayload,
  formatTelegramDeliveryError,
  getTelegramSendMessageUrl,
  maskTelegramDestination,
  maskTelegramSecrets,
} from "./telegram";

export const CHAT_ALERT_PROVIDERS = ["slack", "discord", "teams", "telegram"] as const;
export type ChatAlertProvider = (typeof CHAT_ALERT_PROVIDERS)[number];

export const CHAT_ALERT_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
export type ChatAlertSeverity = (typeof CHAT_ALERT_SEVERITIES)[number];

const TEAMS_HOST_SUFFIXES_EXTENDED = [...ALLOWED_TEAMS_HOST_SUFFIXES, "api.powerplatform.com"];

export interface ValidatedChatAlertUrl {
  url: URL;
  provider: ChatAlertProvider;
}

export interface AlertCandidateFinding {
  type?: string | null;
  severity: string;
  fileLocation?: string | null;
  lineStart?: number | null;
  description?: string | null;
  explanation?: string | null;
  fingerprint?: string | null;
}

export interface BuildScanChatAlertArgs {
  repositoryFullName: string;
  prNumber: number;
  findings: readonly AlertCandidateFinding[];
  minSeverity?: ChatAlertSeverity;
  webUrl?: string;
  dashboardUrl?: string;
  telegramChatId?: string;
  isTest?: boolean;
}

export interface ChatAlertChannelRecord {
  id: string;
  userId: string;
  organizationLogin?: string | null;
  name: string;
  provider: string;
  encryptedUrl: string;
  maskedUrl: string;
  minSeverity: string;
  enabled: boolean;
}

export interface DispatchScanChatAlertsParams {
  scanJobId?: string;
  deliveryId?: string | null;
  correlationId?: string;
  userId?: string | null;
  repositoryFullName: string;
  prNumber: number;
  findings: readonly AlertCandidateFinding[];
  webUrl?: string;
  dashboardUrl?: string;
  dispatchConfig?: DispatchConfig;
  maxRetries?: number;
  initialBackoffMs?: number;
}

export interface ChannelDispatchResult {
  channelId: string;
  channelName: string;
  provider: ChatAlertProvider;
  success: boolean;
  attempts: number;
  error?: string;
}

export interface DispatchScanChatAlertsResult {
  attempted: number;
  sent: number;
  failed: number;
  results: ChannelDispatchResult[];
}

export const CHANNEL_DEDUPE_TTL_SECONDS = 86_400; // 24 hours
export const CHANNEL_DEDUPE_PREFIX = "chat-alert:channel:";
const inMemoryChannelDedupe = new Set<string>();

export function clearInMemoryChatChannelDedupe(): void {
  inMemoryChannelDedupe.clear();
}

export function normalizeChatAlertSeverity(
  value: unknown,
  fallback: ChatAlertSeverity = "HIGH",
): ChatAlertSeverity {
  const parsed = parseSeverity(value);
  if (parsed && parsed !== "NONE") {
    return parsed as ChatAlertSeverity;
  }
  return fallback;
}

export function isTeamsHostAllowed(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return TEAMS_HOST_SUFFIXES_EXTENDED.some(
    (suffix) => clean === suffix || clean.endsWith(`.${suffix}`),
  );
}

/**
 * Validates an incoming webhook URL for Slack, Discord, or Microsoft Teams against an
 * explicit host allowlist with strict SSRF guards.
 */
export function assertChatAlertChannelUrl(
  rawUrl: string,
  expectedProvider?: ChatAlertProvider,
): ValidatedChatAlertUrl {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new Error("Webhook URL is missing.");
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawUrl.trim());
  } catch {
    throw new Error("Invalid webhook URL format.");
  }

  if (parsedUrl.protocol !== "https:") {
    throw new Error(`Invalid webhook scheme "${parsedUrl.protocol}" — only https is allowed.`);
  }

  if (parsedUrl.username || parsedUrl.password) {
    throw new Error("Webhook URL must not embed credentials.");
  }

  if (parsedUrl.port && parsedUrl.port !== "" && parsedUrl.port !== "443") {
    throw new Error("Webhook URL must not specify a custom port.");
  }

  const hostname = parsedUrl.hostname.toLowerCase().replace(/^\[|\]$/g, "");

  let detected: ValidatedChatAlertUrl | null = null;
  if (
    hostname === "hooks.slack.com" ||
    hostname === "discord.com" ||
    hostname === "discordapp.com" ||
    hostname === "ptb.discord.com" ||
    hostname === "canary.discord.com"
  ) {
    const res = assertChatWebhookUrl(rawUrl);
    detected = { url: res.url, provider: res.provider };
  } else if (hostname === TELEGRAM_API_HOST) {
    const target = assertTelegramEndpointUrl(rawUrl);
    detected = { url: target.endpointUrl, provider: "telegram" };
  } else if (hostname.endsWith(".api.powerplatform.com")) {
    if (!parsedUrl.pathname || parsedUrl.pathname === "/") {
      throw new Error("Teams Power Automate webhook URL must specify a workflow path.");
    }
    detected = { url: parsedUrl, provider: "teams" };
  } else if (isTeamsHostAllowed(hostname)) {
    const url = assertTeamsWebhookUrl(rawUrl);
    detected = { url, provider: "teams" };
  }

  if (!detected) {
    throw new Error(
      `Invalid webhook host "${hostname}" — only official Slack (hooks.slack.com), Discord (discord.com), Microsoft Teams, or Telegram (api.telegram.org) domains are allowed.`,
    );
  }

  if (expectedProvider && detected.provider !== expectedProvider) {
    throw new Error(
      `Webhook URL belongs to provider "${detected.provider}", expected "${expectedProvider}".`,
    );
  }

  return detected;
}

/**
 * Masks sensitive webhook path tokens so stored URLs are safe for UI display and logs.
 */
export function maskChatChannelUrl(rawUrl: string | null | undefined): string {
  if (!rawUrl || typeof rawUrl !== "string" || !rawUrl.trim()) {
    return "••••••••••••••••";
  }

  try {
    const { url, provider } = assertChatAlertChannelUrl(rawUrl);
    if (provider === "telegram") {
      const target = assertTelegramEndpointUrl(url.toString());
      return maskTelegramDestination(target.botToken, target.chatId);
    }
    if (provider === "slack" || provider === "discord") {
      return maskWebhookUrl(url.toString()) ?? `${url.origin}/••••••••`;
    }
    // Teams: preserve origin and first path segment, mask remaining path/tokens
    const segments = url.pathname.split("/").filter(Boolean);
    if (segments.length > 1) {
      return `${url.origin}/${segments[0]}/••••••••`;
    }
    return `${url.origin}/••••••••`;
  } catch {
    return "••••••••••••••••";
  }
}

export function encryptChatChannelUrl(rawUrl: string): string {
  return encryptWebhookUrl(rawUrl.trim());
}

export function decryptChatChannelUrl(stored: string): string {
  return decryptWebhookUrl(stored);
}

/**
 * Picks findings at or above `minSeverity` and sorts them highest severity first.
 */
export function selectFindingsForChannel(
  findings: readonly AlertCandidateFinding[],
  minSeverity: ChatAlertSeverity,
): AlertCandidateFinding[] {
  const matching = findings.filter((f) => isAtLeast(f.severity, minSeverity));
  return matching.sort((a, b) => {
    const sevA = parseSeverity(a.severity) ?? "NONE";
    const sevB = parseSeverity(b.severity) ?? "NONE";
    return SEVERITY_ORDER.indexOf(sevA) - SEVERITY_ORDER.indexOf(sevB);
  });
}

function formatSeverityCountSummary(findings: readonly AlertCandidateFinding[]): string {
  const counts = countBySeverity(
    findings.map((f) => ({ severity: parseSeverity(f.severity) ?? "LOW" })),
  );
  const parts: string[] = [];
  for (const level of ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const) {
    if (counts[level] > 0) {
      parts.push(`${level}: ${counts[level]}`);
    }
  }
  return parts.length > 0 ? parts.join(", ") : "None";
}

function formatTopFindingSummary(finding: AlertCandidateFinding | undefined): string {
  if (!finding) {
    return "None";
  }
  const sev = parseSeverity(finding.severity) ?? "HIGH";
  const rawType = (finding.type || "Security Finding").trim();
  const safeType = maskFindingText(rawType).slice(0, 80);
  const rawLoc = (finding.fileLocation || "").trim();
  const safeLoc = rawLoc ? maskFindingText(rawLoc).slice(0, 100) : "";
  const lineSuffix =
    typeof finding.lineStart === "number" && finding.lineStart > 0 ? `:${finding.lineStart}` : "";
  return safeLoc ? `[${sev}] ${safeType} (${safeLoc}${lineSuffix})` : `[${sev}] ${safeType}`;
}

function highestSeverityOf(findings: readonly AlertCandidateFinding[]): Severity {
  for (const level of ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const) {
    if (findings.some((f) => parseSeverity(f.severity) === level)) {
      return level;
    }
  }
  return "LOW";
}

function buildPrUrl(repositoryFullName: string, prNumber: number, webUrl?: string): string {
  const base = (webUrl ?? getGitHubWebUrl()).replace(/\/+$/, "");
  return `${base}/${repositoryFullName}/pull/${prNumber}`;
}

function buildDashboardUrl(dashboardUrl?: string): string {
  if (dashboardUrl) return dashboardUrl;
  const appUrl = (process.env.NEXT_PUBLIC_APP_URL || "https://app.secureflow.dev").replace(
    /\/+$/,
    "",
  );
  return `${appUrl}/dashboard`;
}

/**
 * Formats a compact, sanitized notification payload tailored to Slack, Discord, or Teams.
 * Contains: repository, PR link, severity counts, and top finding (never code snippets or secrets).
 */
export function buildScanChatAlertPayload(
  provider: ChatAlertProvider,
  args: BuildScanChatAlertArgs,
): Record<string, unknown> {
  if (provider === "telegram") {
    return buildTelegramAlertPayload({
      chatId: args.telegramChatId || "",
      repositoryFullName: args.repositoryFullName,
      prNumber: args.prNumber,
      findings: args.findings,
      webUrl: args.webUrl,
      isTest: args.isTest,
    });
  }

  const { repositoryFullName, prNumber, findings, isTest = false } = args;
  const prUrl = buildPrUrl(repositoryFullName, prNumber, args.webUrl);
  const dashboardUrl = buildDashboardUrl(args.dashboardUrl);
  const sorted = [...findings].sort((a, b) => {
    const sevA = parseSeverity(a.severity) ?? "NONE";
    const sevB = parseSeverity(b.severity) ?? "NONE";
    return SEVERITY_ORDER.indexOf(sevA) - SEVERITY_ORDER.indexOf(sevB);
  });

  const severityCountsText = formatSeverityCountSummary(sorted);
  const topFindingText = formatTopFindingSummary(sorted[0]);
  const peakSeverity = highestSeverityOf(sorted);
  const badge = isTest ? "🧪" : peakSeverity === "CRITICAL" ? "🚨" : "⚠️";
  const heading = isTest ? `${badge} SecureFlow Test Alert` : `${badge} SecureFlow Security Alert`;

  if (provider === "slack") {
    return {
      text: `${heading}: ${repositoryFullName}#${prNumber} (${severityCountsText}) — Top: ${topFindingText}`,
      blocks: [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: heading,
            emoji: true,
          },
        },
        {
          type: "section",
          fields: [
            {
              type: "mrkdwn",
              text: `*Repository:*\n\`${repositoryFullName}\``,
            },
            {
              type: "mrkdwn",
              text: `*Pull Request:*\n<${prUrl}|#${prNumber}>`,
            },
            {
              type: "mrkdwn",
              text: `*Severity Counts:*\n${severityCountsText}`,
            },
            {
              type: "mrkdwn",
              text: `*Top Finding:*\n${topFindingText}`,
            },
          ],
        },
        {
          type: "actions",
          elements: [
            {
              type: "button",
              text: { type: "plain_text", text: "View Pull Request", emoji: true },
              url: prUrl,
              style: peakSeverity === "CRITICAL" ? "danger" : "primary",
            },
            {
              type: "button",
              text: { type: "plain_text", text: "Open Dashboard", emoji: true },
              url: dashboardUrl,
            },
          ],
        },
      ],
    };
  }

  if (provider === "discord") {
    const colorMap: Record<Severity, number> = {
      CRITICAL: 0xe02424,
      HIGH: 0xf97316,
      MEDIUM: 0xeab308,
      LOW: 0x3b82f6,
      NONE: 0x6b7280,
    };
    return {
      content: `${heading} — **${repositoryFullName}** ([#${prNumber}](${prUrl})) | ${severityCountsText} | Top: ${topFindingText}`,
      embeds: [
        {
          title: heading,
          url: prUrl,
          color: colorMap[peakSeverity],
          fields: [
            { name: "Repository", value: `\`${repositoryFullName}\``, inline: true },
            { name: "Pull Request", value: `[#${prNumber}](${prUrl})`, inline: true },
            { name: "Severity Counts", value: severityCountsText, inline: false },
            { name: "Top Finding", value: topFindingText, inline: false },
          ],
          footer: { text: "SecureFlow Security Scanner" },
          timestamp: new Date().toISOString(),
        },
      ],
    };
  }

  // Microsoft Teams MessageCard
  const themeColor =
    peakSeverity === "CRITICAL" ? "D9383A" : peakSeverity === "HIGH" ? "F97316" : "2563EB";
  return {
    "@type": "MessageCard",
    "@context": "https://schema.org/extensions",
    themeColor,
    summary: `${heading}: ${repositoryFullName}#${prNumber} (${severityCountsText})`,
    title: heading,
    sections: [
      {
        activityTitle: `${repositoryFullName}#${prNumber}`,
        text: `Findings matching your alert threshold were detected. Top finding: ${topFindingText}`,
        facts: [
          { name: "Repository", value: repositoryFullName },
          { name: "Pull Request", value: `[#${prNumber}](${prUrl})` },
          { name: "Severity Counts", value: severityCountsText },
          { name: "Top Finding", value: topFindingText },
        ],
        markdown: true,
      },
    ],
    potentialAction: [
      {
        "@type": "OpenUri",
        name: "View Pull Request",
        targets: [{ os: "default", uri: prUrl }],
      },
      {
        "@type": "OpenUri",
        name: "View Dashboard",
        targets: [{ os: "default", uri: dashboardUrl }],
      },
    ],
  };
}

async function claimChannelDeliveryLock(
  dedupeBase: string,
  channelId: string,
  redisClient: any = redis,
): Promise<boolean> {
  if (!dedupeBase) return true;
  const key = `${CHANNEL_DEDUPE_PREFIX}${dedupeBase}:${channelId}`;

  if (redisClient && typeof redisClient.set === "function") {
    try {
      const res = await redisClient.set(key, "1", "EX", CHANNEL_DEDUPE_TTL_SECONDS, "NX");
      return res === "OK";
    } catch {
      // Fallback to in-memory dedupe set
    }
  }

  if (inMemoryChannelDedupe.has(key)) {
    return false;
  }
  inMemoryChannelDedupe.add(key);
  return true;
}

export async function deliverChatAlertToUrl(
  rawUrl: string,
  args: BuildScanChatAlertArgs,
  options: {
    expectedProvider?: ChatAlertProvider;
    maxRetries?: number;
    initialBackoffMs?: number;
    maxRetryDelayMs?: number;
    timeoutMs?: number;
    config?: DispatchConfig;
  } = {},
): Promise<{
  provider: ChatAlertProvider;
  maskedUrl: string;
  success: boolean;
  attempts: number;
  error?: string;
}> {
  let validated: ValidatedChatAlertUrl;
  try {
    validated = assertChatAlertChannelUrl(rawUrl, options.expectedProvider);
  } catch (err) {
    return {
      provider: options.expectedProvider ?? "slack",
      maskedUrl: maskChatChannelUrl(rawUrl),
      success: false,
      attempts: 0,
      error: maskTelegramSecrets(err instanceof Error ? err.message : String(err)),
    };
  }

  let outboundUrl = validated.url.toString();
  let telegramChatId = args.telegramChatId;
  if (validated.provider === "telegram") {
    const tg = assertTelegramEndpointUrl(outboundUrl);
    outboundUrl = getTelegramSendMessageUrl(tg.endpointUrl);
    telegramChatId = tg.chatId;
  }

  const payload = buildScanChatAlertPayload(validated.provider, {
    ...args,
    ...(telegramChatId ? { telegramChatId } : {}),
  });
  const maxRetries = options.maxRetries ?? 2;
  const initialBackoffMs = options.initialBackoffMs ?? 150;
  const maxRetryDelayMs = options.maxRetryDelayMs ?? 15_000;
  const baseConfig = options.config ?? resolveDispatchConfig();

  const config: DispatchConfig = {
    ...baseConfig,
    allowedHosts: [validated.url.hostname],
    allowInsecureHttp: false,
    allowPrivateNetworks: false,
    timeoutMs: options.timeoutMs ?? 5_000,
  };

  let attempts = 0;
  let lastError: string | undefined;

  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    attempts = attempt;
    try {
      const res = await dispatchOutboundWebhook(
        {
          url: outboundUrl,
          payload,
        },
        { config },
      );
      if (res.status >= 200 && res.status < 300) {
        return {
          provider: validated.provider,
          maskedUrl: maskChatChannelUrl(validated.url.toString()),
          success: true,
          attempts,
        };
      }
      const resAny = res as {
        status: number;
        bodyPreview?: string;
        retryAfterSeconds?: number;
      };
      lastError =
        validated.provider === "telegram"
          ? formatTelegramDeliveryError(resAny.status, resAny.bodyPreview)
          : `Chat webhook responded with HTTP ${resAny.status}`;
      const isRetryable = resAny.status === 429 || resAny.status >= 500;
      if (!isRetryable || attempt >= maxRetries) {
        break;
      }
      const expDelay = initialBackoffMs * Math.pow(2, attempt - 1);
      const rateLimitDelay =
        resAny.status === 429 && typeof resAny.retryAfterSeconds === "number"
          ? Math.max(expDelay, resAny.retryAfterSeconds * 1000)
          : expDelay;
      await delayMs(Math.min(rateLimitDelay, maxRetryDelayMs));
    } catch (err) {
      if (err instanceof OutboundDeliveryError) {
        lastError =
          validated.provider === "telegram"
            ? formatTelegramDeliveryError(err.status, err.bodyPreview)
            : maskTelegramSecrets(err.message);
        if (!err.retryable || attempt >= maxRetries) {
          break;
        }
        const expDelay = initialBackoffMs * Math.pow(2, attempt - 1);
        const rateLimitDelay =
          err.status === 429 && typeof err.retryAfterSeconds === "number"
            ? Math.max(expDelay, err.retryAfterSeconds * 1000)
            : expDelay;
        await delayMs(Math.min(rateLimitDelay, maxRetryDelayMs));
      } else {
        lastError = maskTelegramSecrets(err instanceof Error ? err.message : String(err));
        if (attempt >= maxRetries) {
          break;
        }
        await delayMs(Math.min(initialBackoffMs * Math.pow(2, attempt - 1), maxRetryDelayMs));
      }
    }
  }

  return {
    provider: validated.provider,
    maskedUrl: maskChatChannelUrl(validated.url.toString()),
    success: false,
    attempts,
    error: maskTelegramSecrets(lastError || "Unknown webhook delivery error"),
  };
}

async function recordChannelAuditLog(params: {
  userId?: string | null;
  repositoryFullName: string;
  prNumber: number;
  channelId: string;
  channelName: string;
  provider: ChatAlertProvider;
  maskedUrl: string;
  minSeverity: ChatAlertSeverity;
  success: boolean;
  attempts: number;
  error?: string;
  findingsCount: number;
  correlationId?: string;
  scanJobId?: string;
  deliveryId?: string | null;
}): Promise<void> {
  if (!params.userId) return;
  try {
    await (prisma as any).auditLog?.create?.({
      data: sanitizeAuditLogInput({
        userId: params.userId,
        action: params.success ? "CHAT_ALERT_DISPATCHED" : "CHAT_ALERT_DISPATCH_FAILED",
        resource: `${params.repositoryFullName}#${params.prNumber}`,
        decision: params.success ? "SUCCESS" : "FAILURE",
        metadata: {
          channelId: params.channelId,
          channelName: params.channelName,
          provider: params.provider,
          maskedUrl: params.maskedUrl,
          minSeverity: params.minSeverity,
          attempts: params.attempts,
          findingsCount: params.findingsCount,
          ...(params.error ? { error: params.error } : {}),
          ...(params.correlationId ? { correlationId: params.correlationId } : {}),
          ...(params.scanJobId ? { scanJobId: params.scanJobId } : {}),
          ...(params.deliveryId ? { deliveryId: params.deliveryId } : {}),
        },
      }),
    });
  } catch (err) {
    console.warn("[ChatAlertChannels] Failed to write audit log entry:", err);
  }
}

/**
 * Dispatches real-time compact alerts to all enabled `ChatAlertChannel` entries configured
 * for the user/organization whose `minSeverity` threshold is met by the scan's findings.
 *
 * - Clean scans (0 findings) or findings strictly below every channel's threshold send nothing.
 * - Failing channels never throw or fail the scan/PR comment and record failures in AuditLog.
 */
export async function dispatchScanChatAlerts(
  params: DispatchScanChatAlertsParams,
): Promise<DispatchScanChatAlertsResult> {
  const summary: DispatchScanChatAlertsResult = {
    attempted: 0,
    sent: 0,
    failed: 0,
    results: [],
  };

  try {
    if (!params.userId || !Array.isArray(params.findings) || params.findings.length === 0) {
      return summary;
    }

    const repoOwner = params.repositoryFullName.split("/")[0]?.trim() || "";
    const channels: ChatAlertChannelRecord[] =
      (await (prisma as any).chatAlertChannel?.findMany?.({
        where: {
          userId: params.userId,
          enabled: true,
          provider: { in: [...CHAT_ALERT_PROVIDERS] },
          ...(repoOwner
            ? {
                OR: [{ organizationLogin: null }, { organizationLogin: repoOwner }],
              }
            : {}),
        },
        orderBy: { createdAt: "asc" },
      })) ?? [];

    if (channels.length === 0) {
      return summary;
    }

    const dedupeBase = params.deliveryId || params.scanJobId || "";

    for (const channel of channels) {
      const minSeverity = normalizeChatAlertSeverity(channel.minSeverity, "HIGH");
      const matchingFindings = selectFindingsForChannel(params.findings, minSeverity);
      if (matchingFindings.length === 0) {
        continue;
      }

      if (dedupeBase) {
        const claimed = await claimChannelDeliveryLock(dedupeBase, channel.id);
        if (!claimed) {
          continue;
        }
      }

      summary.attempted += 1;
      const decryptedUrl = decryptChatChannelUrl(channel.encryptedUrl);
      const expectedProvider = CHAT_ALERT_PROVIDERS.includes(channel.provider as ChatAlertProvider)
        ? (channel.provider as ChatAlertProvider)
        : undefined;

      const delivery = decryptedUrl
        ? await deliverChatAlertToUrl(
            decryptedUrl,
            {
              repositoryFullName: params.repositoryFullName,
              prNumber: params.prNumber,
              findings: matchingFindings,
              minSeverity,
              webUrl: params.webUrl,
              dashboardUrl: params.dashboardUrl,
            },
            {
              expectedProvider,
              config: params.dispatchConfig,
              maxRetries: params.maxRetries ?? 2,
              initialBackoffMs: params.initialBackoffMs ?? 150,
            },
          )
        : {
            provider: expectedProvider ?? "slack",
            maskedUrl: channel.maskedUrl || "••••••••••••••••",
            success: false,
            attempts: 0,
            error: "Failed to decrypt stored chat webhook URL.",
          };

      if (delivery.success) {
        summary.sent += 1;
      } else {
        summary.failed += 1;
      }

      summary.results.push({
        channelId: channel.id,
        channelName: channel.name,
        provider: delivery.provider,
        success: delivery.success,
        attempts: delivery.attempts,
        ...(delivery.error ? { error: delivery.error } : {}),
      });

      try {
        await (prisma as any).chatAlertChannel?.update?.({
          where: { id: channel.id },
          data: {
            lastStatus: delivery.success ? "SUCCESS" : "FAILURE",
            lastError: delivery.success ? null : delivery.error || "Delivery failed",
            lastSentAt: new Date(),
          },
        });
      } catch {
        // Non-blocking status update
      }

      await recordChannelAuditLog({
        userId: params.userId,
        repositoryFullName: params.repositoryFullName,
        prNumber: params.prNumber,
        channelId: channel.id,
        channelName: channel.name,
        provider: delivery.provider,
        maskedUrl: channel.maskedUrl || delivery.maskedUrl,
        minSeverity,
        success: delivery.success,
        attempts: delivery.attempts,
        error: delivery.error,
        findingsCount: matchingFindings.length,
        correlationId: params.correlationId,
        scanJobId: params.scanJobId,
        deliveryId: params.deliveryId,
      });
    }

    return summary;
  } catch (err) {
    console.error("[ChatAlertChannels] Unexpected error dispatching scan alerts:", err);
    return summary;
  }
}
