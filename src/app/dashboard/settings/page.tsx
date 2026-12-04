import SettingsClient from "./settings-client";
import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import {
  getChatWebhookStatus,
  getSlackWebhook,
  getTeamsWebhook,
  getVoiceAlerts,
  getUserRepositoriesWithBadgeStatus,
  getApiTokens,
  getOutboundWebhooks,
  getWeeklyDigestPreference
} from "@/lib/actions/settings";
import { getChatAlertChannels } from "@/lib/actions/chat-alert-channels";
import { getNotificationPreferences } from "@/lib/actions/notifications";

export const dynamic = "force-dynamic";

export default async function SettingsPage() {
  const session = await auth();

  if (!session?.user?.id) {
    redirect("/api/auth/signin");
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  const canManageWebhooks = can(effectiveUser, null, "webhooks:manage");
  const canEditSettings = can(effectiveUser, null, "settings:edit");
  const canManageTokens = can(effectiveUser, null, "api_tokens:manage");

  const [
    chatWebhookStatus,
    initialWebhookUrl,
    initialTeamsWebhookUrl,
    initialVoiceAlertsEnabled,
    initialRepositories,
    initialApiTokens,
    initialOutboundWebhooks,
    initialWeeklyDigestEnabled,
    initialNotificationPreferences,
    initialChatAlertChannels,
  ] = await Promise.all([
    getChatWebhookStatus(),
    getSlackWebhook(),
    getTeamsWebhook(),
    getVoiceAlerts(),
    getUserRepositoriesWithBadgeStatus(),
    getApiTokens(),
    getOutboundWebhooks(),
    getWeeklyDigestPreference(),
    getNotificationPreferences(),
    getChatAlertChannels(),
  ]);

  return (
    <SettingsClient
      initialChatWebhookStatus={chatWebhookStatus}
      initialWebhookUrl={initialWebhookUrl}
      initialTeamsWebhookUrl={initialTeamsWebhookUrl}
      initialVoiceAlertsEnabled={initialVoiceAlertsEnabled}
      initialRepositories={initialRepositories}
      initialApiTokens={initialApiTokens}
      initialOutboundWebhooks={initialOutboundWebhooks}
      initialWeeklyDigestEnabled={initialWeeklyDigestEnabled}
      initialNotificationPreferences={initialNotificationPreferences}
      canManageWebhooks={canManageWebhooks}
      canEditSettings={canEditSettings}
      canManageTokens={canManageTokens}
      initialChatAlertChannels={initialChatAlertChannels}
    />
  );
}
