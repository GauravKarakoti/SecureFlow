import { severityRank, type Severity } from "@/lib/severity";
import { scrubSensitiveData } from "@/lib/redaction";
import {
  DISCORD_EMBED_DESCRIPTION_LIMIT,
  DISCORD_EMBED_TITLE_LIMIT,
  DISCORD_MAX_EMBED_FIELDS,
  MAX_LISTED_FINDINGS,
  SLACK_HEADER_TEXT_LIMIT,
  SLACK_MAX_BLOCKS,
  SLACK_SECTION_TEXT_LIMIT,
  formatChannelNotificationPayload,
  resolveOverflowSummaryUrl,
  type DiscordEmbedPayload,
  type NotificationChannelType,
  type NotificationFinding,
  type SlackBlock,
  type SlackBlockKitPayload,
} from "./payload-formatter";

export interface DigestAlertEntry {
  repositoryFullName: string;
  finding: NotificationFinding;
  dashboardUrl?: string;
}

export interface DigestChannelTarget {
  channelId: string;
  channelType: NotificationChannelType;
  minSeverity: Severity;
  dashboardUrl?: string;
  appUrl?: string;
}

export interface SeverityDigestSummary {
  channelId: string;
  channelType: NotificationChannelType;
  totalMatched: number;
  listedCount: number;
  overflowCount: number;
  countsBySeverity: Record<Severity, number>;
  overflowUrl: string;
  payload: SlackBlockKitPayload | DiscordEmbedPayload | Record<string, unknown>;
}

const DIGEST_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;

function clampText(text: string, maxLen: number): string {
  const scrubbed = scrubSensitiveData(text);
  if (scrubbed.length <= maxLen) return scrubbed;
  return `${scrubbed.slice(0, Math.max(0, maxLen - 3))}...`;
}

function emptySeverityCounts(): Record<Severity, number> {
  return { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
}

/**
 * Formats a cross-repository severity digest for Slack Block Kit or Discord Embeds,
 * enforcing `minSeverity`, masking secrets, and capping listed findings at 10
 * with a deterministic overflow summary link.
 */
export function formatSeverityDigestForChannel(
  entries: readonly DigestAlertEntry[],
  target: DigestChannelTarget,
  now: Date = new Date(),
): SeverityDigestSummary | null {
  const minRank = severityRank(target.minSeverity);
  const eligible = entries
    .filter((entry) => severityRank(entry.finding.severity) <= minRank)
    .sort((a, b) => severityRank(a.finding.severity) - severityRank(b.finding.severity));

  if (eligible.length === 0) {
    return null;
  }

  const countsBySeverity = emptySeverityCounts();
  for (const item of eligible) {
    countsBySeverity[item.finding.severity] += 1;
  }

  const listed = eligible.slice(0, MAX_LISTED_FINDINGS);
  const overflowCount = Math.max(0, eligible.length - listed.length);
  const primaryRepo = eligible[0].repositoryFullName;
  const overflowUrl = resolveOverflowSummaryUrl({
    repositoryFullName: primaryRepo,
    dashboardUrl: target.dashboardUrl ?? eligible[0].dashboardUrl,
    appUrl: target.appUrl,
  });

  const severityBreakdownText = DIGEST_SEVERITY_ORDER.filter(
    (sev) => (countsBySeverity[sev as Severity] ?? 0) > 0,
  )
    .map((sev) => `${sev}: ${countsBySeverity[sev as Severity]}`)
    .join(" | ");

  if (target.channelType === "SLACK") {
    const blocks: SlackBlock[] = [
      {
        type: "header",
        text: {
          type: "plain_text",
          text: clampText(
            `SecureFlow Digest: ${eligible.length} finding(s) (${target.minSeverity}+)`,
            SLACK_HEADER_TEXT_LIMIT,
          ),
          emoji: true,
        },
      },
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: clampText(`*Breakdown:* ${severityBreakdownText}`, SLACK_SECTION_TEXT_LIMIT),
        },
      },
    ];

    for (const item of listed) {
      if (blocks.length >= SLACK_MAX_BLOCKS - 2) break;
      const lineSuffix =
        typeof item.finding.lineStart === "number" ? `:${item.finding.lineStart}` : "";
      const snippet = item.finding.codeSnippet
        ? `\n\`${clampText(item.finding.codeSnippet, 180)}\``
        : "";
      blocks.push({
        type: "section",
        text: {
          type: "mrkdwn",
          text: clampText(
            `*[${item.finding.severity}]* \`${item.repositoryFullName}\` — *${item.finding.title}* (\`${item.finding.fileLocation}${lineSuffix}\`)${snippet}`,
            SLACK_SECTION_TEXT_LIMIT,
          ),
        },
      });
    }

    if (overflowCount > 0) {
      blocks.push({
        type: "context",
        elements: [
          {
            type: "mrkdwn",
            text: clampText(
              `+${overflowCount} more finding(s) omitted. <${overflowUrl}|View full digest>`,
              SLACK_SECTION_TEXT_LIMIT,
            ),
          },
        ],
      });
    }

    return {
      channelId: target.channelId,
      channelType: target.channelType,
      totalMatched: eligible.length,
      listedCount: listed.length,
      overflowCount,
      countsBySeverity,
      overflowUrl,
      payload: {
        text: clampText(
          `SecureFlow Digest: ${eligible.length} finding(s) (${severityBreakdownText})`,
          300,
        ),
        blocks,
      },
    };
  }

  if (target.channelType === "DISCORD") {
    const fields = listed.slice(0, DISCORD_MAX_EMBED_FIELDS).map((item) => {
      const lineSuffix =
        typeof item.finding.lineStart === "number" ? `:${item.finding.lineStart}` : "";
      return {
        name: clampText(`[${item.finding.severity}] ${item.repositoryFullName}`, 256),
        value: clampText(
          `${item.finding.title} (${item.finding.fileLocation}${lineSuffix})${
            item.finding.codeSnippet ? ` — ${item.finding.codeSnippet}` : ""
          }`,
          1024,
        ),
        inline: false,
      };
    });

    if (overflowCount > 0 && fields.length < DISCORD_MAX_EMBED_FIELDS) {
      fields.push({
        name: "Additional Findings",
        value: clampText(`+${overflowCount} more finding(s). View all: ${overflowUrl}`, 1024),
        inline: false,
      });
    }

    return {
      channelId: target.channelId,
      channelType: target.channelType,
      totalMatched: eligible.length,
      listedCount: listed.length,
      overflowCount,
      countsBySeverity,
      overflowUrl,
      payload: {
        embeds: [
          {
            title: clampText(
              `SecureFlow Digest: ${eligible.length} finding(s)`,
              DISCORD_EMBED_TITLE_LIMIT,
            ),
            description: clampText(severityBreakdownText, DISCORD_EMBED_DESCRIPTION_LIMIT),
            color: countsBySeverity.CRITICAL > 0 ? 0xe11d48 : 0xf59e0b,
            fields,
            timestamp: now.toISOString(),
            footer: { text: "SecureFlow Security Digest" },
          },
        ],
      },
    };
  }

  const fallbackPayload = formatChannelNotificationPayload({
    channelType: target.channelType,
    minSeverity: target.minSeverity,
    repositoryFullName: primaryRepo,
    findings: eligible.map((e) => e.finding),
    dashboardUrl: target.dashboardUrl,
    appUrl: target.appUrl,
    now,
  });

  return {
    channelId: target.channelId,
    channelType: target.channelType,
    totalMatched: eligible.length,
    listedCount: listed.length,
    overflowCount,
    countsBySeverity,
    overflowUrl,
    payload: (fallbackPayload ?? { summary: severityBreakdownText }) as unknown as Record<
      string,
      unknown
    >,
  };
}
