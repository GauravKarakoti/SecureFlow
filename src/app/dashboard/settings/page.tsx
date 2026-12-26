import SettingsClient from "./settings-client";
import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { getExpectedAccountConfirmationName } from "@/lib/privacy/account-privacy";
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
  getWeeklyDigestPreference,
  getPrCommentFormat,
  getTimezonePreference,
} from "@/lib/actions/settings";
import { getChatAlertChannels } from "@/lib/actions/chat-alert-channels";
import { getIncidentAlertChannels } from "@/lib/actions/incident-alert-channels";
import { getNotificationPreferences } from "@/lib/actions/notifications";
import { getSsoConfigAction } from "@/lib/actions/sso";
import { listUserSessions } from "@/lib/auth/sessions";
import {
  getDismissalApprovalPolicy,
  listEligibleApproverCandidates,
} from "@/lib/triage/approval-workflow";
import { getCalendarFeedTokenStatus } from "@/lib/findings/calendar-feed-token";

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

  const currentSessionId = (session as { sessionId?: string | null }).sessionId ?? null;

  const [
    chatWebhookStatus,
    initialWebhookUrl,
    initialTeamsWebhookUrl,
    initialVoiceAlertsEnabled,
    initialRepositories,
    initialApiTokens,
    initialOutboundWebhooks,
    initialWeeklyDigestEnabled,
    initialPrCommentFormat,
    initialTimezone,
    initialNotificationPreferences,
    initialChatAlertChannels,
    initialSsoConfig,
    initialIncidentAlertChannels,
    initialSessions,
    initialDismissalPolicy,
    initialApproverCandidates,
    initialCalendarFeedStatus,
  ] = await Promise.all([
    getChatWebhookStatus(),
    getSlackWebhook(),
    getTeamsWebhook(),
    getVoiceAlerts(),
    getUserRepositoriesWithBadgeStatus(),
    getApiTokens(),
    getOutboundWebhooks(),
    getWeeklyDigestPreference(),
    getPrCommentFormat(),
    getTimezonePreference(),
    getNotificationPreferences(),
    getChatAlertChannels(),
    getSsoConfigAction(),
    getIncidentAlertChannels(),
    listUserSessions(session.user.id, { currentSessionId }),
    getDismissalApprovalPolicy(),
    listEligibleApproverCandidates({ id: session.user.id, ...effectiveUser }),
    getCalendarFeedTokenStatus(session.user.id),
  ]);

  const accountName = getExpectedAccountConfirmationName({
    githubLogin: (session.user as { githubLogin?: string | null }).githubLogin,
    name: session.user.name,
    email: session.user.email,
    codename: (session.user as { codename?: string | null }).codename,
    id: session.user.id,
  });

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
      initialPrCommentFormat={initialPrCommentFormat}
      initialTimezone={initialTimezone}
      initialNotificationPreferences={initialNotificationPreferences}
      accountName={accountName}
      canManageWebhooks={canManageWebhooks}
      canEditSettings={canEditSettings}
      canManageTokens={canManageTokens}
      initialChatAlertChannels={initialChatAlertChannels}
      initialSsoConfig={initialSsoConfig}
      initialIncidentAlertChannels={initialIncidentAlertChannels}
      initialSessions={initialSessions}
      initialDismissalPolicy={initialDismissalPolicy}
      initialApproverCandidates={initialApproverCandidates}
      initialCalendarFeedStatus={{
        hasToken: initialCalendarFeedStatus.hasToken,
        tokenPrefix: initialCalendarFeedStatus.tokenPrefix,
        createdAt: initialCalendarFeedStatus.createdAt
          ? initialCalendarFeedStatus.createdAt.toISOString()
          : null,
      }}
    />
  );
}
