import { createHash } from "node:crypto";
import { severityRank } from "@/lib/severity";
import {
  formatChannelNotificationPayload,
  type FormattedChannelPayload,
  type NotificationFinding,
} from "./payload-formatter";
import {
  formatSeverityDigestForChannel,
  type DigestAlertEntry,
  type SeverityDigestSummary,
} from "./digest-formatter";
import { AlertCooldownCoalescer } from "./coalesced-alert-guard";

export type AlertChannelType = "SLACK" | "DISCORD" | "TEAMS" | "TELEGRAM" | "EMAIL";

export interface AlertChannelRule {
  id: string;
  type: AlertChannelType;
  minSeverity: string;
  enabled?: boolean;
  repositoryAllowlist?: readonly string[];
  quietHoursUtc?: {
    startHour: number;
    endHour: number;
  };
  digestMode?: boolean;
}

export interface SecurityAlertEvent {
  id: string;
  repository: string;
  severity: string;
  title: string;
  fingerprint?: string | null;
  slaBreached?: boolean;
  timestampUtc?: Date | string;
  type?: string;
  description?: string | null;
  explanation?: string | null;
  codeSnippet?: string | null;
  fileLocation?: string | null;
  lineStart?: number | null;
  prNumber?: number | null;
  scanId?: string | null;
  dashboardUrl?: string;
}

export interface RoutedAlertDispatch {
  alertId: string;
  channelId: string;
  channelType: AlertChannelType;
  deliveryMode: "IMMEDIATE" | "DIGEST";
  quietHoursBypassed: boolean;
  dedupKey: string;
}

export interface SuppressedAlertRecord {
  alertId: string;
  channelId: string;
  reason: "CHANNEL_DISABLED" | "BELOW_SEVERITY_THRESHOLD" | "REPOSITORY_EXCLUDED" | "QUIET_HOURS";
}

export interface AlertRoutingPlan {
  dispatches: RoutedAlertDispatch[];
  suppressed: SuppressedAlertRecord[];
}

export interface PreparedChannelDispatch {
  channelId: string;
  channelType: AlertChannelType;
  repositoryFullName: string;
  minSeverity: string;
  deliveryMode: "IMMEDIATE" | "DIGEST";
  dispatches: RoutedAlertDispatch[];
  payload: FormattedChannelPayload;
}

export interface AlertDispatchPreparationPlan {
  routing: AlertRoutingPlan;
  prepared: PreparedChannelDispatch[];
}

export function isWithinUtcQuietHours(
  utcHour: number,
  quietHours: { startHour: number; endHour: number } | undefined,
): boolean {
  if (!quietHours) return false;
  const start = ((Math.floor(quietHours.startHour) % 24) + 24) % 24;
  const end = ((Math.floor(quietHours.endHour) % 24) + 24) % 24;
  if (start === end) return false;
  if (start < end) {
    return utcHour >= start && utcHour < end;
  }
  return utcHour >= start || utcHour < end;
}

export function computeAlertDedupKey(
  channelId: string,
  alert: Pick<SecurityAlertEvent, "id" | "repository" | "fingerprint">,
): string {
  const identity = alert.fingerprint || alert.id;
  return createHash("sha256")
    .update(`${channelId}\0${alert.repository}\0${identity}`)
    .digest("hex")
    .slice(0, 24);
}

export function routeSecurityAlerts(
  alerts: readonly SecurityAlertEvent[],
  channels: readonly AlertChannelRule[],
  options?: { nowUtc?: Date },
): AlertRoutingPlan {
  const dispatches: RoutedAlertDispatch[] = [];
  const suppressed: SuppressedAlertRecord[] = [];
  const seenDedupKeys = new Set<string>();

  for (const alert of alerts) {
    const alertDate = alert.timestampUtc
      ? alert.timestampUtc instanceof Date
        ? alert.timestampUtc
        : new Date(alert.timestampUtc)
      : (options?.nowUtc ?? new Date());
    const utcHour = Number.isNaN(alertDate.getTime()) ? 0 : alertDate.getUTCHours();
    const isCriticalOrBreached =
      String(alert.severity).toUpperCase() === "CRITICAL" || alert.slaBreached === true;

    for (const channel of channels) {
      if (channel.enabled === false) {
        suppressed.push({ alertId: alert.id, channelId: channel.id, reason: "CHANNEL_DISABLED" });
        continue;
      }

      if (
        Array.isArray(channel.repositoryAllowlist) &&
        channel.repositoryAllowlist.length > 0 &&
        !channel.repositoryAllowlist.includes(alert.repository)
      ) {
        suppressed.push({
          alertId: alert.id,
          channelId: channel.id,
          reason: "REPOSITORY_EXCLUDED",
        });
        continue;
      }

      if (severityRank(alert.severity) > severityRank(channel.minSeverity)) {
        suppressed.push({
          alertId: alert.id,
          channelId: channel.id,
          reason: "BELOW_SEVERITY_THRESHOLD",
        });
        continue;
      }

      const inQuietHours = isWithinUtcQuietHours(utcHour, channel.quietHoursUtc);
      if (inQuietHours && !isCriticalOrBreached) {
        suppressed.push({ alertId: alert.id, channelId: channel.id, reason: "QUIET_HOURS" });
        continue;
      }

      const dedupKey = computeAlertDedupKey(channel.id, alert);
      if (seenDedupKeys.has(dedupKey)) continue;
      seenDedupKeys.add(dedupKey);

      dispatches.push({
        alertId: alert.id,
        channelId: channel.id,
        channelType: channel.type,
        deliveryMode: channel.digestMode && !isCriticalOrBreached ? "DIGEST" : "IMMEDIATE",
        quietHoursBypassed: inQuietHours && isCriticalOrBreached,
        dedupKey,
      });
    }
  }

  return { dispatches, suppressed };
}

/**
 * Evaluates channel routing rules and prepares formatted, severity-filtered,
 * secret-masked outbound payloads per `(channelId, repository)`.
 */
export function prepareAlertDispatches(
  alerts: readonly SecurityAlertEvent[],
  channels: readonly AlertChannelRule[],
  options?: { nowUtc?: Date; appUrl?: string; dashboardUrl?: string },
): AlertDispatchPreparationPlan {
  const routing = routeSecurityAlerts(alerts, channels, options);
  const channelById = new Map(channels.map((c) => [c.id, c]));
  const alertById = new Map(alerts.map((a) => [a.id, a]));

  const buckets = new Map<
    string,
    {
      channel: AlertChannelRule;
      repository: string;
      deliveryMode: "IMMEDIATE" | "DIGEST";
      dispatches: RoutedAlertDispatch[];
      events: SecurityAlertEvent[];
    }
  >();

  for (const dispatch of routing.dispatches) {
    const channel = channelById.get(dispatch.channelId);
    const alert = alertById.get(dispatch.alertId);
    if (!channel || !alert) continue;

    const key = `${dispatch.channelId}\0${alert.repository}`;
    const existing = buckets.get(key);
    if (existing) {
      if (dispatch.deliveryMode === "IMMEDIATE") {
        existing.deliveryMode = "IMMEDIATE";
      }
      existing.dispatches.push(dispatch);
      existing.events.push(alert);
    } else {
      buckets.set(key, {
        channel,
        repository: alert.repository,
        deliveryMode: dispatch.deliveryMode,
        dispatches: [dispatch],
        events: [alert],
      });
    }
  }

  const prepared: PreparedChannelDispatch[] = [];
  for (const bucket of buckets.values()) {
    const findings: NotificationFinding[] = bucket.events.map((event) => ({
      id: event.id,
      type: event.type || "Alert",
      severity: event.severity,
      fileLocation: event.fileLocation || event.repository,
      lineStart: event.lineStart ?? null,
      title: event.title,
      description: event.description ?? event.title,
      explanation: event.explanation ?? null,
      codeSnippet: event.codeSnippet ?? null,
      fingerprint: event.fingerprint ?? null,
    }));

    const firstWithPr = bucket.events.find((e) => typeof e.prNumber === "number");
    const firstWithScan = bucket.events.find((e) => Boolean(e.scanId));
    const firstWithDashboard = bucket.events.find((e) => Boolean(e.dashboardUrl));

    const payload = formatChannelNotificationPayload({
      channelType: bucket.channel.type,
      minSeverity: bucket.channel.minSeverity,
      repositoryFullName: bucket.repository,
      prNumber: firstWithPr?.prNumber ?? null,
      scanId: firstWithScan?.scanId ?? null,
      dashboardUrl: options?.dashboardUrl ?? firstWithDashboard?.dashboardUrl,
      appUrl: options?.appUrl,
      findings,
      now: options?.nowUtc,
    });

    if (!payload) continue;

    prepared.push({
      channelId: bucket.channel.id,
      channelType: bucket.channel.type,
      repositoryFullName: bucket.repository,
      minSeverity: bucket.channel.minSeverity,
      deliveryMode: bucket.deliveryMode,
      dispatches: bucket.dispatches,
      payload,
    });
  }

  return { routing, prepared };
}

/**
 * Aggregates all DIGEST-routed alerts per channel across repositories and formats
 * a unified Slack Block Kit or Discord Embed severity-digest payload.
 */
export function prepareDigestDispatches(
  alerts: readonly SecurityAlertEvent[],
  channels: readonly AlertChannelRule[],
  options?: { nowUtc?: Date; appUrl?: string; dashboardUrl?: string },
): SeverityDigestSummary[] {
  const routing = routeSecurityAlerts(alerts, channels, options);
  const channelById = new Map(channels.map((c) => [c.id, c]));
  const alertById = new Map(alerts.map((a) => [a.id, a]));
  const entriesByChannel = new Map<string, DigestAlertEntry[]>();

  for (const dispatch of routing.dispatches) {
    if (dispatch.deliveryMode !== "DIGEST") continue;
    const alert = alertById.get(dispatch.alertId);
    if (!alert) continue;

    const list = entriesByChannel.get(dispatch.channelId) ?? [];
    list.push({
      repositoryFullName: alert.repository,
      dashboardUrl: alert.dashboardUrl,
      finding: {
        id: alert.id,
        type: alert.type || "Alert",
        severity: alert.severity,
        fileLocation: alert.fileLocation || alert.repository,
        lineStart: alert.lineStart ?? null,
        title: alert.title,
        description: alert.description ?? alert.title,
        explanation: alert.explanation ?? null,
        codeSnippet: alert.codeSnippet ?? null,
        fingerprint: alert.fingerprint ?? null,
      },
    });
    entriesByChannel.set(dispatch.channelId, list);
  }

  const summaries: SeverityDigestSummary[] = [];
  for (const [channelId, entries] of entriesByChannel.entries()) {
    const channel = channelById.get(channelId);
    if (!channel) continue;
    const summary = formatSeverityDigestForChannel(
      entries,
      {
        channelId: channel.id,
        channelType: channel.type,
        minSeverity: channel.minSeverity,
        appUrl: options?.appUrl,
        dashboardUrl: options?.dashboardUrl,
      },
      options?.nowUtc,
    );
    if (summary) {
      summaries.push(summary);
    }
  }
  return summaries;
}

export function routeAlertsWithCooldownCoalescer(
  alerts: readonly SecurityAlertEvent[],
  channels: readonly AlertChannelRule[],
  coalescer: AlertCooldownCoalescer,
  nowMs = Date.now(),
): {
  dispatched: Array<RoutedAlertDispatch & { coalesceReason: string }>;
  coalescedCount: number;
} {
  const plan = routeSecurityAlerts(alerts, channels, { nowUtc: new Date(nowMs) });
  const alertById = new Map(alerts.map((a) => [a.id, a]));
  const dispatched: Array<RoutedAlertDispatch & { coalesceReason: string }> = [];
  let coalescedCount = 0;

  for (const d of plan.dispatches) {
    const alert = alertById.get(d.alertId);
    const decision = coalescer.evaluate(
      d.channelId,
      d.dedupKey,
      alert?.severity ?? "MEDIUM",
      nowMs,
    );
    if (decision.allowed) {
      dispatched.push({ ...d, coalesceReason: decision.reason });
    } else {
      coalescedCount += 1;
    }
  }

  return { dispatched, coalescedCount };
}
