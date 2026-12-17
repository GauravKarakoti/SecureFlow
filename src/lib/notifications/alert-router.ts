import { createHash } from "node:crypto";
import { severityRank } from "@/lib/severity";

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
