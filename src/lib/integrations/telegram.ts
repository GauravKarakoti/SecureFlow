import { maskFindingText } from "@/lib/armor/secret-masking";
import { sanitizeNotificationMessage } from "@/lib/notifications/format";
import { getGitHubWebUrl } from "@/lib/github/app-auth";
import { SEVERITY_ORDER, parseSeverity, type Severity } from "@/lib/severity";

export const TELEGRAM_API_HOST = "api.telegram.org";

const TELEGRAM_BOT_TOKEN_PATTERN = /^\d{5,16}:[A-Za-z0-9_-]{20,128}$/;
const TELEGRAM_CHAT_ID_PATTERN = /^-?\d{5,20}$|^@[a-zA-Z0-9_]{5,64}$/;
const TELEGRAM_URL_TOKEN_PATH_PATTERN = /^\/bot([^/]+)\/sendMessage$/;

export interface TelegramTarget {
  botToken: string;
  chatId: string;
  endpointUrl: URL;
}

export interface BuildTelegramAlertPayloadArgs {
  chatId: string;
  repositoryFullName: string;
  prNumber: number;
  findings: ReadonlyArray<{
    type?: string | null;
    severity: string;
    fileLocation?: string | null;
    lineStart?: number | null;
  }>;
  webUrl?: string;
  isTest?: boolean;
}

export function validateTelegramBotToken(rawToken: string): string {
  if (typeof rawToken !== "string" || !rawToken.trim()) {
    throw new Error("Telegram bot token is required.");
  }
  const token = rawToken.trim();
  if (!TELEGRAM_BOT_TOKEN_PATTERN.test(token)) {
    throw new Error(
      "Invalid Telegram bot token format. Expected <bot_id>:<secret> from @BotFather.",
    );
  }
  return token;
}

export function validateTelegramChatId(rawChatId: string): string {
  if (typeof rawChatId !== "string" || !rawChatId.trim()) {
    throw new Error("Telegram chat ID is required.");
  }
  const chatId = rawChatId.trim();
  if (!TELEGRAM_CHAT_ID_PATTERN.test(chatId)) {
    throw new Error(
      "Invalid Telegram chat ID. Expected a numeric ID (e.g. -1001234567890) or @channel_username.",
    );
  }
  return chatId;
}

/**
 * Encodes a validated Telegram Bot API endpoint + target chat ID into the HTTPS URL
 * stored AES-256-GCM encrypted in `ChatAlertChannel.encryptedUrl`.
 */
export function buildTelegramEndpointUrl(botToken: string, chatId: string): string {
  const validToken = validateTelegramBotToken(botToken);
  const validChatId = validateTelegramChatId(chatId);
  const url = new URL(`https://${TELEGRAM_API_HOST}/bot${validToken}/sendMessage`);
  url.searchParams.set("chat_id", validChatId);
  return url.toString();
}

export function assertTelegramEndpointUrl(rawUrl: string): TelegramTarget {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("Invalid Telegram destination URL.");
  }

  if (parsed.protocol !== "https:") {
    throw new Error(`Invalid Telegram scheme "${parsed.protocol}" — only https is allowed.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Telegram URL must not embed basic-auth credentials.");
  }
  if (parsed.port && parsed.port !== "" && parsed.port !== "443") {
    throw new Error("Telegram URL must not specify a custom port.");
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (hostname !== TELEGRAM_API_HOST) {
    throw new Error(`Invalid Telegram API host "${hostname}".`);
  }

  const match = TELEGRAM_URL_TOKEN_PATH_PATTERN.exec(parsed.pathname);
  if (!match) {
    throw new Error(
      "Invalid Telegram Bot API path. Expected https://api.telegram.org/bot<token>/sendMessage.",
    );
  }

  const botToken = validateTelegramBotToken(decodeURIComponent(match[1]!));
  const rawChatId = parsed.searchParams.get("chat_id") || "";
  const chatId = validateTelegramChatId(rawChatId);

  return {
    botToken,
    chatId,
    endpointUrl: parsed,
  };
}

/**
 * Returns the outbound `https://api.telegram.org/bot<token>/sendMessage` URL without
 * query params so `chat_id` is transmitted exclusively in the JSON body.
 */
export function getTelegramSendMessageUrl(url: URL): string {
  return `${url.origin}${url.pathname}`;
}

export function maskTelegramChatId(chatId: string): string {
  const clean = chatId.trim();
  if (clean.length <= 4) {
    return "••••";
  }
  if (clean.startsWith("@")) {
    return `@${clean.slice(1, 3)}••••${clean.slice(-2)}`;
  }
  const prefix = clean.startsWith("-100") ? "-100" : clean.startsWith("-") ? "-" : "";
  const tail = clean.slice(-4);
  return `${prefix}••••${tail}`;
}

export function maskTelegramDestination(botToken: string, chatId: string): string {
  const botId = botToken.split(":")[0] || "bot";
  const maskedBotId = botId.length > 4 ? `${botId.slice(0, 3)}•••` : "•••";
  return `Telegram Bot (${maskedBotId}:••••••••) → Chat ${maskTelegramChatId(chatId)}`;
}

export function maskTelegramSecrets(text: string): string {
  if (!text) return "";
  return text.replace(/\bbot\d{5,16}:[A-Za-z0-9_-]{10,128}/gi, "bot[REDACTED]");
}

function escapeTelegramHtml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function sanitizeRuleName(rawRule: string | null | undefined): string {
  const base = (rawRule || "Security Finding").trim();
  const stripped = sanitizeNotificationMessage(maskFindingText(base));
  return stripped.slice(0, 120) || "Security Finding";
}

function sanitizeRepositoryName(repo: string): string {
  const clean = maskFindingText((repo || "unknown/repository").trim()).replace(/[`\r\n]/g, "");
  return clean.slice(0, 140) || "unknown/repository";
}

/**
 * Formats a concise Telegram alert message containing severity, repository,
 * pull request link, and rule name — never secret values or code snippets.
 */
export function buildTelegramAlertPayload(
  args: BuildTelegramAlertPayloadArgs,
): Record<string, unknown> {
  const sorted = [...args.findings].sort((a, b) => {
    const sevA = parseSeverity(a.severity) ?? "NONE";
    const sevB = parseSeverity(b.severity) ?? "NONE";
    return SEVERITY_ORDER.indexOf(sevA) - SEVERITY_ORDER.indexOf(sevB);
  });

  const topFinding = sorted[0];
  const peakSeverity: Severity = parseSeverity(topFinding?.severity) ?? "HIGH";
  const safeRepo = sanitizeRepositoryName(args.repositoryFullName);
  const safeRuleName = sanitizeRuleName(topFinding?.type);
  const prBase = (args.webUrl ?? getGitHubWebUrl()).replace(/\/+$/, "");
  const prUrl = `${prBase}/${encodeURI(safeRepo)}/pull/${args.prNumber}`;

  const badge = args.isTest ? "🧪" : peakSeverity === "CRITICAL" ? "🚨" : "⚠️";
  const heading = args.isTest ? `${badge} SecureFlow Test Alert` : `${badge} SecureFlow Alert`;
  const countSuffix = sorted.length > 1 ? ` (+${sorted.length - 1} more)` : "";

  const lines = [
    `<b>${escapeTelegramHtml(heading)}</b>`,
    `<b>Severity:</b> ${escapeTelegramHtml(peakSeverity)}`,
    `<b>Repository:</b> ${escapeTelegramHtml(safeRepo)}`,
    `<b>Rule:</b> ${escapeTelegramHtml(safeRuleName)}${escapeTelegramHtml(countSuffix)}`,
    `<b>Pull Request:</b> <a href="${escapeTelegramHtml(prUrl)}">#${args.prNumber}</a>`,
  ];

  const text = lines.join("\n").slice(0, 4096);

  return {
    chat_id: args.chatId,
    text,
    parse_mode: "HTML",
    disable_web_page_preview: true,
  };
}

/**
 * Converts Telegram Bot API HTTP errors into concise user-actionable messages
 * without leaking bot tokens or raw internal details.
 */
export function formatTelegramDeliveryError(
  status: number | undefined,
  bodyPreview?: string,
): string {
  let apiDescription = "";
  if (bodyPreview) {
    try {
      const parsed = JSON.parse(bodyPreview) as { description?: unknown };
      if (typeof parsed.description === "string") {
        apiDescription = maskTelegramSecrets(parsed.description).trim();
      }
    } catch {
      // Non-JSON response preview
    }
  }

  if (status === 401) {
    return "Invalid Telegram bot token (HTTP 401). Please verify the token from @BotFather.";
  }
  if (status === 403) {
    return "Telegram bot lacks permission to message this chat (HTTP 403). Add the bot to the chat or start a conversation first.";
  }
  if (status === 404) {
    return apiDescription
      ? `Telegram endpoint or bot token rejected (HTTP 404): ${apiDescription}`
      : "Invalid Telegram bot token or endpoint not found (HTTP 404).";
  }
  if (status === 400) {
    return apiDescription
      ? `Invalid Telegram destination or chat ID (HTTP 400): ${apiDescription}`
      : "Invalid Telegram destination or chat ID (HTTP 400).";
  }
  if (status === 429) {
    return apiDescription
      ? `Telegram rate limit exceeded (HTTP 429): ${apiDescription}`
      : "Telegram rate limit exceeded (HTTP 429). Retry after backoff.";
  }
  if (status) {
    return apiDescription
      ? `Telegram API responded with HTTP ${status}: ${apiDescription}`
      : `Telegram API responded with HTTP ${status}.`;
  }
  return apiDescription || "Telegram delivery failed.";
}
