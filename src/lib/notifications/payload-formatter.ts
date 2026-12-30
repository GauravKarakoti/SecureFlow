import { maskFindingText } from "@/lib/armor/secret-masking";
import { buildSlackInteractiveButtons } from "@/lib/integrations/slack-actions";
import { resolveRoutingTierForSeverity } from "./coalesced-alert-guard";
import {
  SEVERITY_ORDER,
  compareSeverity,
  countBySeverity,
  isAtLeast,
  normalizeSeverity,
  severityBadge,
  type Severity,
  type StoredSeverity,
} from "@/lib/severity";

export type NotificationChannelType = "SLACK" | "DISCORD" | "TEAMS" | "TELEGRAM" | "EMAIL";

/** Maximum number of findings rendered verbatim before deterministic overflow truncation. */
export const MAX_LISTED_FINDINGS = 10;

/** Slack Block Kit platform caps. */
export const SLACK_MAX_BLOCKS = 50;
export const SLACK_HEADER_TEXT_LIMIT = 150;
export const SLACK_SECTION_TEXT_LIMIT = 3000;
export const SLACK_CONTEXT_TEXT_LIMIT = 2000;

/** Discord Webhook & Embed platform caps. */
export const DISCORD_MAX_EMBEDS = 10;
export const DISCORD_MAX_EMBED_FIELDS = 25;
export const DISCORD_CONTENT_LIMIT = 2000;
export const DISCORD_EMBED_TITLE_LIMIT = 256;
export const DISCORD_EMBED_DESCRIPTION_LIMIT = 4096;
export const DISCORD_EMBED_FIELD_NAME_LIMIT = 256;
export const DISCORD_EMBED_FIELD_VALUE_LIMIT = 1024;
export const DISCORD_EMBED_FOOTER_LIMIT = 2048;
export const DISCORD_EMBED_TOTAL_CHARS_LIMIT = 6000;

const MAX_FINDING_SUMMARY_CHARS = 220;
const MAX_SNIPPET_PREVIEW_CHARS = 120;

export interface NotificationFinding {
  id?: string;
  type: string;
  severity: Severity | StoredSeverity | string;
  fileLocation: string;
  lineStart?: number | null;
  title?: string | null;
  description?: string | null;
  explanation?: string | null;
  codeSnippet?: string | null;
  fingerprint?: string | null;
}

export interface FormatNotificationPayloadInput {
  channelType: NotificationChannelType;
  minSeverity?: Severity | string;
  repositoryFullName: string;
  prNumber?: number | null;
  scanId?: string | null;
  dashboardUrl?: string;
  appUrl?: string;
  findings: readonly NotificationFinding[];
  maxFindings?: number;
  now?: Date;
}

export interface SeverityGroup {
  severity: Severity;
  findings: NotificationFinding[];
}

export interface GroupedFilteredFindings {
  threshold: Severity;
  totalQualifying: number;
  displayedCount: number;
  overflowCount: number;
  highestSeverity: Severity | null;
  countsBySeverity: Readonly<Record<Severity, number>>;
  groups: SeverityGroup[];
}

export interface SlackBlock {
  type: "header" | "section" | "context" | "actions" | "divider";
  text?: {
    type: "plain_text" | "mrkdwn";
    text: string;
    emoji?: boolean;
  };
  fields?: Array<{
    type: "mrkdwn" | "plain_text";
    text: string;
  }>;
  elements?: Array<Record<string, unknown>>;
}

export interface SlackBlockKitPayload {
  text: string;
  blocks: SlackBlock[];
}

export interface DiscordEmbedField {
  name: string;
  value: string;
  inline?: boolean;
}

export interface DiscordEmbed {
  title: string;
  description: string;
  url?: string;
  color: number;
  fields: DiscordEmbedField[];
  footer: {
    text: string;
  };
  timestamp: string;
}

export interface DiscordEmbedPayload {
  content: string;
  allowed_mentions: {
    parse: string[];
  };
  embeds: DiscordEmbed[];
}

export interface GenericAlertPayload {
  channelType: "TEAMS" | "TELEGRAM" | "EMAIL";
  repositoryFullName: string;
  prNumber?: number | null;
  minSeverity: Severity;
  totalFindings: number;
  overflowCount: number;
  summaryUrl: string;
  summaryText: string;
  groups: Array<{
    severity: Severity;
    count: number;
    items: string[];
  }>;
}

export type FormattedChannelPayload =
  SlackBlockKitPayload | DiscordEmbedPayload | GenericAlertPayload;

const DISCORD_SEVERITY_COLORS: Readonly<Record<Severity, number>> = {
  CRITICAL: 0xe02424,
  HIGH: 0xea580c,
  MEDIUM: 0xeab308,
  LOW: 0x2563eb,
  NONE: 0x6b7280,
};

function clipText(text: string, limit: number): string {
  if (limit <= 0) return "";
  if (text.length <= limit) return text;
  if (limit === 1) return text.slice(0, 1);
  return `${text.slice(0, limit - 1)}…`;
}

/**
 * Masks credential/secret literals, normalizes whitespace, and prevents Slack
 * `<...>` control sequences or accidental `@here`/`@channel` broadcasts.
 */
function sanitizeSlackText(text: string): string {
  if (!text) return "";
  const masked = maskFindingText(text).replace(/\s+/g, " ").trim();
  return masked
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/@(here|channel|everyone)\b/gi, "@\u200B$1");
}

/**
 * Masks credential/secret literals, normalizes whitespace, and neutralizes
 * `@everyone` / `@here` / role mentions for Discord.
 */
function sanitizeDiscordText(text: string): string {
  if (!text) return "";
  const masked = maskFindingText(text).replace(/\s+/g, " ").trim();
  return masked
    .replace(/@(everyone|here)\b/gi, "@\u200B$1")
    .replace(/<@([!&]?\d+)>/g, "<@\u200B$1>");
}

function sanitizePlainText(text: string): string {
  if (!text) return "";
  return maskFindingText(text).replace(/\s+/g, " ").trim();
}

function normalizeHttpUrl(rawUrl: string | undefined): string | null {
  if (!rawUrl || typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Computes a deterministic dashboard link for overflow summaries and action buttons.
 */
export function resolveOverflowSummaryUrl(params: {
  dashboardUrl?: string;
  appUrl?: string;
  repositoryFullName?: string;
  prNumber?: number | null;
  scanId?: string | null;
}): string {
  const explicit = normalizeHttpUrl(params.dashboardUrl);
  if (explicit) {
    return explicit;
  }

  const rawBase = params.appUrl || process.env.NEXT_PUBLIC_APP_URL || "https://app.secureflow.dev";
  const normalizedBase =
    normalizeHttpUrl(rawBase)?.replace(/\/+$/, "") ?? "https://app.secureflow.dev";

  if (params.scanId) {
    return `${normalizedBase}/dashboard/scans/${encodeURIComponent(params.scanId)}`;
  }

  const query = new URLSearchParams();
  if (params.repositoryFullName) {
    query.set("repo", params.repositoryFullName);
  }
  if (typeof params.prNumber === "number" && Number.isFinite(params.prNumber)) {
    query.set("pr", String(params.prNumber));
  }
  const qs = query.toString();
  return qs ? `${normalizedBase}/dashboard?${qs}` : `${normalizedBase}/dashboard`;
}

/**
 * Filters out findings below `minSeverity`, enforces deterministic severity ordering
 * (most severe first), and caps itemized findings at `maxFindings` (default 10).
 */
export function filterAndGroupFindingsBySeverity(
  findings: readonly NotificationFinding[],
  minSeverity: Severity | string = "MEDIUM",
  maxFindings: number = MAX_LISTED_FINDINGS,
): GroupedFilteredFindings {
  const threshold = normalizeSeverity(minSeverity, "MEDIUM");
  const cap = Math.max(1, Math.min(MAX_LISTED_FINDINGS, Math.floor(maxFindings)));

  const qualifying = findings
    .filter((finding) => isAtLeast(finding.severity, threshold))
    .slice()
    .sort((a, b) => compareSeverity(a.severity, b.severity));

  const countsBySeverity = countBySeverity(qualifying);
  const displayed = qualifying.slice(0, cap);
  const overflowCount = Math.max(0, qualifying.length - displayed.length);

  const highestSeverity = SEVERITY_ORDER.find((level) => countsBySeverity[level] > 0) ?? null;

  const groupedMap = new Map<Severity, NotificationFinding[]>();
  for (const finding of displayed) {
    const sev = normalizeSeverity(finding.severity, "MEDIUM");
    const bucket = groupedMap.get(sev);
    if (bucket) {
      bucket.push(finding);
    } else {
      groupedMap.set(sev, [finding]);
    }
  }

  const groups: SeverityGroup[] = [];
  for (const level of SEVERITY_ORDER) {
    const bucket = groupedMap.get(level);
    if (bucket && bucket.length > 0) {
      groups.push({ severity: level, findings: bucket });
    }
  }

  return {
    threshold,
    totalQualifying: qualifying.length,
    displayedCount: displayed.length,
    overflowCount,
    highestSeverity,
    countsBySeverity,
    groups,
  };
}

function formatSeverityBreakdown(counts: Readonly<Record<Severity, number>>): string {
  const parts = SEVERITY_ORDER.filter((level) => counts[level] > 0).map(
    (level) => `${counts[level]} ${level}`,
  );
  return parts.join(", ");
}

function buildMaskedFindingParts(finding: NotificationFinding): {
  location: string;
  summary: string;
  snippetPreview: string | null;
} {
  const locationParts = [finding.fileLocation || "unknown-file"];
  if (typeof finding.lineStart === "number" && finding.lineStart > 0) {
    locationParts.push(`L${finding.lineStart}`);
  }
  const location = locationParts.join(":");

  const rawSummary =
    finding.explanation || finding.description || finding.title || "Security finding detected.";
  const summary = clipText(rawSummary, MAX_FINDING_SUMMARY_CHARS);

  const snippetRaw = finding.codeSnippet ? finding.codeSnippet.trim() : "";
  const snippetPreview = snippetRaw ? clipText(snippetRaw, MAX_SNIPPET_PREVIEW_CHARS) : null;

  return { location, summary, snippetPreview };
}

function packLinesWithinLimit(
  lines: readonly string[],
  maxChunkChars: number,
  separator: string = "\n",
): string[] {
  const chunks: string[] = [];
  let current = "";

  for (const line of lines) {
    const safeLine = clipText(line, maxChunkChars);
    if (!current) {
      current = safeLine;
      continue;
    }
    if (current.length + separator.length + safeLine.length <= maxChunkChars) {
      current += separator + safeLine;
    } else {
      chunks.push(current);
      current = safeLine;
    }
  }

  if (current) {
    chunks.push(current);
  }
  return chunks;
}

/**
 * Formats severity-filtered, secret-masked Slack Block Kit JSON strictly within
 * Slack's 50-block and 3,000-char section limits.
 */
export function formatSlackBlockKitPayload(
  input: Omit<FormatNotificationPayloadInput, "channelType">,
): SlackBlockKitPayload | null {
  const grouped = filterAndGroupFindingsBySeverity(
    input.findings,
    input.minSeverity ?? "MEDIUM",
    input.maxFindings ?? MAX_LISTED_FINDINGS,
  );
  if (grouped.totalQualifying === 0) {
    return null;
  }

  const summaryUrl = resolveOverflowSummaryUrl(input);
  const prSuffix = input.prNumber ? ` #${input.prNumber}` : "";
  const safeRepo = sanitizeSlackText(input.repositoryFullName || "repository");
  const breakdown = formatSeverityBreakdown(grouped.countsBySeverity);
  const noun = grouped.totalQualifying === 1 ? "finding" : "findings";

  const fallbackText = clipText(
    `🛡️ SecureFlow: ${grouped.totalQualifying} ${noun} (>= ${grouped.threshold}) in ${safeRepo}${prSuffix} [${breakdown}]`,
    SLACK_SECTION_TEXT_LIMIT,
  );

  const blocks: SlackBlock[] = [
    {
      type: "header",
      text: {
        type: "plain_text",
        text: clipText(
          `🛡️ SecureFlow Alert — ${input.repositoryFullName || "repository"}${prSuffix}`,
          SLACK_HEADER_TEXT_LIMIT,
        ),
        emoji: true,
      },
    },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: clipText(
          `*${grouped.totalQualifying} ${noun}* meeting *>= ${grouped.threshold}* in <${summaryUrl}|\`${safeRepo}${prSuffix}\`>\n*Breakdown:* ${breakdown}`,
          SLACK_SECTION_TEXT_LIMIT,
        ),
      },
    },
  ];

  // Reserve slots for optional overflow summary block and actions block so total blocks <= 50.
  const reservedTailBlocks = (grouped.overflowCount > 0 ? 1 : 0) + 1;
  const maxContentBlocks = SLACK_MAX_BLOCKS - blocks.length - reservedTailBlocks;

  for (const group of grouped.groups) {
    if (blocks.length >= SLACK_MAX_BLOCKS - reservedTailBlocks) {
      break;
    }

    const totalInSeverity = grouped.countsBySeverity[group.severity];
    const headerLine = `*${severityBadge(group.severity)}* (${group.findings.length}${
      totalInSeverity > group.findings.length ? ` of ${totalInSeverity}` : ""
    })`;

    const lines = group.findings.map((finding) => {
      const parts = buildMaskedFindingParts(finding);
      const safeType = sanitizeSlackText(finding.type || "Finding");
      const safeLoc = sanitizeSlackText(parts.location).replace(/`/g, "'");
      const safeSummary = sanitizeSlackText(parts.summary);
      const snippetSuffix = parts.snippetPreview
        ? ` | Snippet: \`${sanitizeSlackText(parts.snippetPreview).replace(/`/g, "'")}\``
        : "";
      return `• *${safeType}* (\`${safeLoc}\`): ${safeSummary}${snippetSuffix}`;
    });

    const chunks = packLinesWithinLimit([headerLine, ...lines], SLACK_SECTION_TEXT_LIMIT, "\n");
    for (const chunk of chunks) {
      if (blocks.length >= 2 + maxContentBlocks) {
        break;
      }
      blocks.push({
        type: "section",
        text: {
          type: "mrkdwn",
          text: clipText(chunk, SLACK_SECTION_TEXT_LIMIT),
        },
      });
    }
  }

  if (grouped.overflowCount > 0 && blocks.length < SLACK_MAX_BLOCKS - 1) {
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: clipText(
          `_+${grouped.overflowCount} additional ${
            grouped.overflowCount === 1 ? "finding" : "findings"
          } truncated (${grouped.displayedCount} of ${grouped.totalQualifying} shown)._ <${summaryUrl}|View all ${grouped.totalQualifying} findings>`,
          SLACK_SECTION_TEXT_LIMIT,
        ),
      },
    });
  }

  if (blocks.length < SLACK_MAX_BLOCKS) {
    blocks.push({
      type: "actions",
      elements: [
        {
          type: "button",
          text: {
            type: "plain_text",
            text: "View in SecureFlow",
            emoji: true,
          },
          url: summaryUrl,
          ...(grouped.highestSeverity === "CRITICAL" ? { style: "danger" } : {}),
        },
        ...buildSlackInteractiveButtons({
          repositoryFullName: input.repositoryFullName || "repository",
          ...(typeof input.prNumber === "number" ? { prNumber: input.prNumber } : {}),
          ...(input.scanId ? { scanResultId: input.scanId } : {}),
        }).map((btn) => btn as unknown as Record<string, unknown>),
      ],
    });
  }

  return {
    text: fallbackText,
    blocks: blocks.slice(0, SLACK_MAX_BLOCKS),
  };
}

/** Computes total character count across a Discord embed for the 6,000-char platform limit. */
export function computeDiscordEmbedCharCount(embed: DiscordEmbed): number {
  let total = embed.title.length + embed.description.length + (embed.footer?.text?.length ?? 0);
  for (const field of embed.fields) {
    total += field.name.length + field.value.length;
  }
  return total;
}

/**
 * Formats severity-filtered, secret-masked Discord Embed JSON strictly within
 * Discord's 25-field, 1024-char field value, and 6000-char total embed limits.
 */
export function formatDiscordEmbedPayload(
  input: Omit<FormatNotificationPayloadInput, "channelType">,
): DiscordEmbedPayload | null {
  const grouped = filterAndGroupFindingsBySeverity(
    input.findings,
    input.minSeverity ?? "MEDIUM",
    input.maxFindings ?? MAX_LISTED_FINDINGS,
  );
  if (grouped.totalQualifying === 0) {
    return null;
  }

  const summaryUrl = resolveOverflowSummaryUrl(input);
  const prSuffix = input.prNumber ? ` #${input.prNumber}` : "";
  const safeRepo = sanitizeDiscordText(input.repositoryFullName || "repository");
  const breakdown = formatSeverityBreakdown(grouped.countsBySeverity);
  const noun = grouped.totalQualifying === 1 ? "finding" : "findings";
  const topSeverity = grouped.highestSeverity ?? "MEDIUM";

  const content = clipText(
    `🛡️ **SecureFlow Alert** — **${grouped.totalQualifying}** ${noun} (>= ${grouped.threshold}) in \`${safeRepo}\`${prSuffix}`,
    DISCORD_CONTENT_LIMIT,
  );

  const title = clipText(
    `🛡️ SecureFlow Security Alert — ${safeRepo}${prSuffix}`,
    DISCORD_EMBED_TITLE_LIMIT,
  );

  const overflowNotice =
    grouped.overflowCount > 0
      ? `\n\n**+${grouped.overflowCount} more ${
          grouped.overflowCount === 1 ? "finding" : "findings"
        } omitted** (${grouped.displayedCount} of ${grouped.totalQualifying} shown) — [View all ${grouped.totalQualifying} findings](${summaryUrl})`
      : `\n\n[Open SecureFlow Dashboard](${summaryUrl})`;

  const description = clipText(
    `Found **${grouped.totalQualifying}** ${noun} at or above **${grouped.threshold}** threshold.\n**Breakdown:** ${breakdown}${overflowNotice}`,
    DISCORD_EMBED_DESCRIPTION_LIMIT,
  );

  const footerText = clipText(
    `SecureFlow Outbound Alerting • Threshold: ${grouped.threshold}`,
    DISCORD_EMBED_FOOTER_LIMIT,
  );

  const rawFields: DiscordEmbedField[] = [];
  for (const group of grouped.groups) {
    const totalInSeverity = grouped.countsBySeverity[group.severity];
    const baseName = `${severityBadge(group.severity)} (${group.findings.length}${
      totalInSeverity > group.findings.length ? ` of ${totalInSeverity}` : ""
    })`;

    const lines = group.findings.map((finding) => {
      const parts = buildMaskedFindingParts(finding);
      const safeType = sanitizeDiscordText(finding.type || "Finding");
      const safeLoc = sanitizeDiscordText(parts.location).replace(/`/g, "'");
      const safeSummary = sanitizeDiscordText(parts.summary);
      const snippetSuffix = parts.snippetPreview
        ? ` | \`${sanitizeDiscordText(parts.snippetPreview).replace(/`/g, "'")}\``
        : "";
      return `• **${safeType}** (\`${safeLoc}\`): ${safeSummary}${snippetSuffix}`;
    });

    const valueChunks = packLinesWithinLimit(lines, DISCORD_EMBED_FIELD_VALUE_LIMIT, "\n");
    valueChunks.forEach((chunk, idx) => {
      if (rawFields.length >= DISCORD_MAX_EMBED_FIELDS) return;
      const suffix = valueChunks.length > 1 ? ` (${idx + 1}/${valueChunks.length})` : "";
      rawFields.push({
        name: clipText(`${baseName}${suffix}`, DISCORD_EMBED_FIELD_NAME_LIMIT),
        value: clipText(chunk, DISCORD_EMBED_FIELD_VALUE_LIMIT),
        inline: false,
      });
    });
  }

  // Enforce total 6,000-character embed ceiling across title, description, footer, and all fields.
  const baseOverhead = title.length + description.length + footerText.length;
  const fields: DiscordEmbedField[] = [];
  let remainingBudget = Math.max(0, DISCORD_EMBED_TOTAL_CHARS_LIMIT - baseOverhead);

  for (const field of rawFields) {
    if (fields.length >= DISCORD_MAX_EMBED_FIELDS) break;
    if (remainingBudget <= field.name.length + 16) {
      break;
    }
    const maxValBudget = Math.min(
      DISCORD_EMBED_FIELD_VALUE_LIMIT,
      remainingBudget - field.name.length,
    );
    const trimmedValue = clipText(field.value, maxValBudget);
    fields.push({
      name: field.name,
      value: trimmedValue,
      inline: false,
    });
    remainingBudget -= field.name.length + trimmedValue.length;
  }

  const embed: DiscordEmbed = {
    title,
    description,
    url: summaryUrl,
    color: DISCORD_SEVERITY_COLORS[topSeverity],
    fields,
    footer: {
      text: footerText,
    },
    timestamp: (input.now ?? new Date()).toISOString(),
  };

  return {
    content,
    allowed_mentions: { parse: [] },
    embeds: [embed],
  };
}

/**
 * Formats an outbound alert payload for the requested channel type, applying
 * `minSeverity` filtering, secret masking, severity grouping, and >10 overflow truncation.
 * Returns `null` when no findings meet the channel threshold.
 */
export function formatChannelNotificationPayload(
  input: FormatNotificationPayloadInput,
): FormattedChannelPayload | null {
  if (input.channelType === "SLACK") {
    return formatSlackBlockKitPayload(input);
  }
  if (input.channelType === "DISCORD") {
    return formatDiscordEmbedPayload(input);
  }

  const grouped = filterAndGroupFindingsBySeverity(
    input.findings,
    input.minSeverity ?? "MEDIUM",
    input.maxFindings ?? MAX_LISTED_FINDINGS,
  );
  if (grouped.totalQualifying === 0) {
    return null;
  }

  const summaryUrl = resolveOverflowSummaryUrl(input);
  const prSuffix = input.prNumber ? ` #${input.prNumber}` : "";
  const safeRepo = sanitizePlainText(input.repositoryFullName || "repository");
  const breakdown = formatSeverityBreakdown(grouped.countsBySeverity);
  const overflowText =
    grouped.overflowCount > 0
      ? ` (+${grouped.overflowCount} omitted; view all at ${summaryUrl})`
      : "";

  return {
    channelType: input.channelType,
    repositoryFullName: safeRepo,
    prNumber: input.prNumber ?? null,
    minSeverity: grouped.threshold,
    totalFindings: grouped.totalQualifying,
    overflowCount: grouped.overflowCount,
    summaryUrl,
    summaryText: `SecureFlow: ${grouped.totalQualifying} finding(s) >= ${grouped.threshold} in ${safeRepo}${prSuffix} [${breakdown}]${overflowText}`,
    groups: grouped.groups.map((group) => ({
      severity: group.severity,
      count: grouped.countsBySeverity[group.severity],
      items: group.findings.map((finding) => {
        const parts = buildMaskedFindingParts(finding);
        const safeSummary = sanitizePlainText(parts.summary);
        const snippet = parts.snippetPreview
          ? ` | Snippet: ${sanitizePlainText(parts.snippetPreview)}`
          : "";
        return `[${group.severity}] ${sanitizePlainText(finding.type || "Finding")} (${sanitizePlainText(parts.location)}): ${safeSummary}${snippet}`;
      }),
    })),
  };
}

export function formatSeverityRoutedAlertSummary(input: {
  channelType: NotificationChannelType;
  repositoryFullName: string;
  severity: string;
  title: string;
  fileLocation: string;
}): {
  tier: "IMMEDIATE" | "DIGEST";
  formattedSummary: string;
} {
  const tier = resolveRoutingTierForSeverity(input.severity);
  const maskedTitle = maskFindingText(input.title).replace(/\s+/g, " ").trim();
  return {
    tier,
    formattedSummary: `[${input.channelType}:${tier}] ${input.repositoryFullName} (${input.fileLocation}): ${maskedTitle}`,
  };
}
