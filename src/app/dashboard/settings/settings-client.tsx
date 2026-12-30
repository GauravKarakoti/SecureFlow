"use client";

import { useState, useSyncExternalStore, useTransition } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  updateSlackWebhook,
  updateTeamsWebhook,
  updateVoiceAlerts,
  testSlackWebhook,
  testTeamsWebhook,
  updateRepositoryPublicBadge,
  updateRepositoryCodeScanning,
  updateRepositoryPresets,
  updateRepositoryScanSkipSettings,
  updateRepositoryCommentOnClean,
  updateRepositoryStatusLabels,
  updateWeeklyDigestPreference,
  updatePrCommentFormat,
  updateTimezonePreference,
  updateRepositoryRequestChangesOnCritical,
  updateRepositoryCommitEmailSettings,
} from "@/lib/actions/settings";
import { FRAMEWORK_PRESETS } from "@/lib/policies/presets";
import {
  Save,
  MessageSquare,
  Volume2,
  Send,
  Shield,
  AlertTriangle,
  Copy,
  Mail,
  Bell,
  Play,
  Calendar,
  Lock,
  Sliders,
  GitBranch,
  Globe,
} from "lucide-react";
import {
  updateRepositoryBaselineConfig,
  triggerRepositoryBaselineScan,
} from "@/lib/actions/baseline";
import WebhookConfigCard from "@/components/settings/webhook-config-card";
import ApiTokensCard from "@/components/settings/api-tokens-card";
import RemediationCalendarCard from "@/components/settings/remediation-calendar-card";
import OutboundWebhooksCard from "@/components/settings/outbound-webhooks-card";
import ActiveSessionsCard from "@/components/settings/active-sessions-card";
import PrivacyCard from "@/components/settings/privacy-card";
import type { ActiveSessionView } from "@/lib/auth/sessions";
import DismissalApprovalPolicyCard from "@/components/settings/dismissal-approval-policy-card";
import type {
  ApproverCandidateDto,
  DismissalApprovalPolicyDto,
} from "@/lib/triage/approval-workflow";
import { LanguageSwitcher } from "@/components/language-switcher";
import { useTranslations } from "@/components/i18n-provider";
import { useTimezone } from "@/components/timezone-provider";
import { TimeAgo } from "@/components/time-ago";
import { AUTO_TIMEZONE, COMMON_TIMEZONES, normalizePreferredTimezone } from "@/lib/timezone";
import ChatAlertChannelsCard from "@/components/settings/chat-alert-channels-card";
import SsoConfigCard from "@/components/settings/sso-config-card";
import type { OrganizationSsoConfigView } from "@/lib/auth/sso";
import IncidentAlertChannelsCard from "@/components/settings/incident-alert-channels-card";
import type {
  OutboundWebhookView,
  RepoBadgeSetting,
  ApiTokenItem,
  ChatWebhookStatus,
  PrCommentFormat,
} from "@/lib/actions/settings-types";
import { type ChatAlertChannelView } from "@/lib/actions/chat-alert-channels";
import { type IncidentAlertChannelView } from "@/lib/actions/incident-alert-channels";
import { updateNotificationPreferences } from "@/lib/actions/notifications";
import { NotificationPreferencesDto } from "@/lib/notifications/format";

const subscribeToOrigin = () => () => {};
const getBrowserOrigin = () => window.location.origin;
const getServerOrigin = () => "";

function SettingSourceBadge({ source, isLocked }: { source: string; isLocked?: boolean }) {
  const label =
    source === "repository"
      ? "Repository (.secureflow.json)"
      : source === "installation"
        ? "Installation Default"
        : "Built-in Default";
  const badgeClass =
    source === "repository"
      ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
      : source === "installation"
        ? "bg-blue-500/10 text-blue-400 border-blue-500/30"
        : "bg-muted text-muted-foreground border-border";

  return (
    <div className="flex items-center gap-1.5 flex-wrap">
      <Badge
        variant="outline"
        role="status"
        className={`text-[10px] font-mono font-medium gap-1 ${badgeClass}`}
      >
        {source === "repository" ? (
          <GitBranch className="w-2.5 h-2.5 shrink-0" aria-hidden="true" />
        ) : source === "installation" ? (
          <Shield className="w-2.5 h-2.5 shrink-0" aria-hidden="true" />
        ) : (
          <Sliders className="w-2.5 h-2.5 shrink-0" aria-hidden="true" />
        )}
        <span>{label}</span>
      </Badge>
      {isLocked && (
        <Badge
          variant="outline"
          role="status"
          className="text-[10px] font-mono font-medium bg-amber-500/10 text-amber-400 border-amber-500/30 flex items-center gap-1"
        >
          <Lock className="w-2.5 h-2.5 shrink-0" aria-hidden="true" />
          Locked Baseline
        </Badge>
      )}
    </div>
  );
}

export default function SettingsClient({
  initialChatWebhookStatus,
  initialWebhookUrl,
  initialTeamsWebhookUrl,
  initialVoiceAlertsEnabled,
  initialRepositories = [],
  initialApiTokens = [],
  initialOutboundWebhooks = [],
  initialChatAlertChannels = [],
  initialSsoConfig = null,
  initialIncidentAlertChannels = [],
  initialWeeklyDigestEnabled = true,
  initialPrCommentFormat = "detailed",
  initialTimezone = null,
  initialNotificationPreferences = {
    notifyOnAssignment: true,
    notifyOnMention: true,
    notifyOnDismissalExpiry: true,
  },
  accountName = "",
  canManageWebhooks = true,
  canEditSettings = true,
  canManageTokens = true,
  initialSessions = [],
  initialDismissalPolicy = null,
  initialApproverCandidates = [],
  initialCalendarFeedStatus = { hasToken: false, tokenPrefix: null, createdAt: null },
}: {
  initialChatWebhookStatus?: ChatWebhookStatus;
  initialWebhookUrl: string | null;
  initialTeamsWebhookUrl?: string | null;
  initialVoiceAlertsEnabled: boolean;
  initialRepositories?: RepoBadgeSetting[];
  initialApiTokens?: ApiTokenItem[];
  initialOutboundWebhooks?: OutboundWebhookView[];
  initialChatAlertChannels?: ChatAlertChannelView[];
  initialIncidentAlertChannels?: IncidentAlertChannelView[];
  initialWeeklyDigestEnabled?: boolean;
  initialPrCommentFormat?: PrCommentFormat;
  initialTimezone?: string | null;
  initialNotificationPreferences?: NotificationPreferencesDto;
  accountName?: string;
  canManageWebhooks?: boolean;
  canEditSettings?: boolean;
  canManageTokens?: boolean;
  initialSsoConfig?: OrganizationSsoConfigView | null;
  initialSessions?: ActiveSessionView[];
  initialDismissalPolicy?: DismissalApprovalPolicyDto | null;
  initialApproverCandidates?: ApproverCandidateDto[];
  initialCalendarFeedStatus?: {
    hasToken: boolean;
    tokenPrefix: string | null;
    createdAt: string | null;
  };
}) {
  // --- In-app notification preferences state (#1979) ---
  const t = useTranslations("settings");
  const [notifPrefs, setNotifPrefs] = useState<NotificationPreferencesDto>(
    initialNotificationPreferences,
  );
  const [isNotifPending, startNotifTransition] = useTransition();

  const handleNotifPrefToggle = (key: keyof NotificationPreferencesDto, checked: boolean) => {
    setNotifPrefs((prev: any) => ({ ...prev, [key]: checked }));
    startNotifTransition(async () => {
      try {
        const res = await updateNotificationPreferences({ [key]: checked });
        if (res.ok) {
          toast.success("Notification preferences updated.");
        } else {
          toast.error(res.error || "Failed to update notification preferences.");
          setNotifPrefs((prev: any) => ({ ...prev, [key]: !checked }));
        }
      } catch (e: any) {
        toast.error(e.message || "Failed to update notification preferences.");
        setNotifPrefs((prev) => ({ ...prev, [key]: !checked }));
      }
    });
  };

  // --- Slack & Discord Chat Alerts state ---
  const [isSaved, setIsSaved] = useState(Boolean(initialWebhookUrl));
  const [webhookUrl, setWebhookUrl] = useState(initialWebhookUrl || "");
  const [isPending, startTransition] = useTransition();
  const [isSlackTesting, startSlackTest] = useTransition();
  const [slackInteractiveStatus, setSlackInteractiveStatus] = useState<{
    checked: boolean;
    enabled: boolean;
    endpoint: string;
  } | null>(null);
  const [isCheckingSlackInteractive, startCheckingSlackInteractive] = useTransition();

  // --- Teams state ---
  const [teamsWebhookUrl, setTeamsWebhookUrl] = useState(initialTeamsWebhookUrl || "");
  const [isTeamsPending, startTeamsTransition] = useTransition();
  const [isTeamsTesting, startTeamsTest] = useTransition();

  // --- Voice alerts state ---
  const [voiceAlertsEnabled, setVoiceAlertsEnabled] = useState(initialVoiceAlertsEnabled);
  const [isVoicePending, startVoiceTransition] = useTransition();

  // --- Weekly Security Digest state ---
  const [weeklyDigestEnabled, setWeeklyDigestEnabled] = useState(initialWeeklyDigestEnabled);
  const [isDigestPending, startDigestTransition] = useTransition();

  // --- PR Comment Format state (#2540) ---
  const [prCommentFormat, setPrCommentFormat] = useState<PrCommentFormat>(initialPrCommentFormat);
  const [isCommentFormatPending, startCommentFormatTransition] = useTransition();

  // --- Display Timezone state (#2590) ---
  const { browserTimezone, setPreferredTimezone: setContextTimezone } = useTimezone();
  const [selectedTimezone, setSelectedTimezone] = useState<string>(
    () => normalizePreferredTimezone(initialTimezone) ?? AUTO_TIMEZONE,
  );
  const [isTimezonePending, startTimezoneTransition] = useTransition();

  // --- Status badges state ---
  const [repositories, setRepositories] = useState<RepoBadgeSetting[]>(initialRepositories);
  const [skipLabelInputs, setSkipLabelInputs] = useState<Record<string, string>>(() =>
    Object.fromEntries(initialRepositories.map((r) => [r.id, r.skipLabel ?? "skip-secureflow"])),
  );
  const [commitEmailDomainInputs, setCommitEmailDomainInputs] = useState<Record<string, string>>(
    () =>
      Object.fromEntries(
        initialRepositories.map((r) => [r.id, (r.commitEmailAllowedDomains ?? []).join(", ")]),
      ),
  );
  const [isBadgePending, startBadgeTransition] = useTransition();
  const appOrigin = useSyncExternalStore(subscribeToOrigin, getBrowserOrigin, getServerOrigin);

  const handleSave = () => {
    startTransition(async () => {
      try {
        await updateSlackWebhook(webhookUrl);
        setIsSaved(true);
        setWebhookUrl("");
        toast.success("Settings saved successfully.");
      } catch (e: any) {
        toast.error(e.message || "Failed to save settings.");
      }
    });
  };

  const handleTestSlack = () => {
    if (!webhookUrl && !isSaved) {
      toast.error("Enter a Slack webhook URL first to test.");
      return;
    }
    startSlackTest(async () => {
      try {
        const res = await testSlackWebhook(webhookUrl);
        if (res.success) {
          toast.success("Slack test notification sent successfully!");
        } else {
          toast.error(res.error || "Failed to deliver Slack test notification.");
        }
      } catch (e: any) {
        toast.error(e.message || "Failed to send Slack test notification.");
      }
    });
  };

  const handleCheckSlackInteractiveActions = () => {
    startCheckingSlackInteractive(async () => {
      try {
        const res = await fetch("/api/integrations/slack/actions", { cache: "no-store" });
        const data = (await res.json().catch(() => ({}))) as {
          interactiveActionsEnabled?: boolean;
          endpoint?: string;
          error?: string;
        };
        if (!res.ok) {
          toast.error(data.error || "Failed to verify Slack interactive action endpoint.");
          return;
        }
        const enabled = Boolean(data.interactiveActionsEnabled);
        setSlackInteractiveStatus({
          checked: true,
          enabled,
          endpoint: data.endpoint || "/api/integrations/slack/actions",
        });
        if (enabled) {
          toast.success("Slack interactive triage actions are enabled and ready.");
        } else {
          toast.error(
            "SLACK_SIGNING_SECRET is not configured; Slack interactive buttons will be rejected until set.",
          );
        }
      } catch {
        toast.error("Failed to verify Slack interactive action endpoint.");
      }
    });
  };

  const handleSaveTeams = () => {
    startTeamsTransition(async () => {
      try {
        await updateTeamsWebhook(teamsWebhookUrl);
        toast.success("Teams settings saved successfully.");
      } catch (e: any) {
        toast.error(e.message || "Failed to save Teams settings.");
      }
    });
  };

  const handleTestTeams = () => {
    if (!teamsWebhookUrl || !teamsWebhookUrl.trim()) {
      toast.error("Enter a Microsoft Teams webhook URL first to test.");
      return;
    }
    startTeamsTest(async () => {
      try {
        const res = await testTeamsWebhook(teamsWebhookUrl);
        if (res.success) {
          toast.success("Microsoft Teams test notification sent successfully!");
        } else {
          toast.error(res.error || "Failed to deliver Teams test notification.");
        }
      } catch (e: any) {
        toast.error(e.message || "Failed to send Teams test notification.");
      }
    });
  };

  const handleVoiceToggle = (checked: boolean) => {
    setVoiceAlertsEnabled(checked);
    startVoiceTransition(async () => {
      try {
        await updateVoiceAlerts(checked);
        toast.success(
          checked
            ? "Voice alerts enabled. You will hear audio alerts for critical findings."
            : "Voice alerts disabled.",
        );
      } catch (e: any) {
        // Roll back optimistic update on failure
        setVoiceAlertsEnabled(!checked);
        toast.error(e.message || "Failed to update voice alert preference.");
      }
    });
  };

  const handleDigestToggle = (checked: boolean) => {
    setWeeklyDigestEnabled(checked);
    startDigestTransition(async () => {
      try {
        const res = await updateWeeklyDigestPreference(checked);
        if (res.success) {
          toast.success(
            checked ? "Weekly security digest enabled." : "Weekly security digest disabled.",
          );
        } else {
          setWeeklyDigestEnabled(!checked);
          toast.error("Failed to update weekly digest preference.");
        }
      } catch (e: unknown) {
        setWeeklyDigestEnabled(!checked);
        toast.error(e instanceof Error ? e.message : "Failed to update weekly digest preference.");
      }
    });
  };

  const handlePrCommentFormatChange = (nextFormat: PrCommentFormat) => {
    if (nextFormat === prCommentFormat) return;
    const previous = prCommentFormat;
    setPrCommentFormat(nextFormat);
    startCommentFormatTransition(async () => {
      try {
        const res = await updatePrCommentFormat(nextFormat);
        if (res.success) {
          toast.success(
            nextFormat === "compact"
              ? "PR comments switched to compact summary mode."
              : "PR comments switched to detailed report mode.",
          );
        } else {
          setPrCommentFormat(previous);
          toast.error("Failed to update PR comment format.");
        }
      } catch (e: unknown) {
        setPrCommentFormat(previous);
        toast.error(e instanceof Error ? e.message : "Failed to update PR comment format.");
      }
    });
  };

  const handleTimezoneChange = (nextValue: string) => {
    const previous = selectedTimezone;
    const normalized = nextValue === AUTO_TIMEZONE ? null : normalizePreferredTimezone(nextValue);
    const nextStateValue = normalized ?? AUTO_TIMEZONE;
    setSelectedTimezone(nextStateValue);
    setContextTimezone(normalized);

    startTimezoneTransition(async () => {
      try {
        const res = await updateTimezonePreference(normalized);
        if (res.success) {
          const saved = res.timezone ?? AUTO_TIMEZONE;
          setSelectedTimezone(saved);
          setContextTimezone(res.timezone);
          toast.success(
            res.timezone
              ? `Display timezone updated to ${res.timezone}.`
              : `Display timezone reset to browser default (${browserTimezone}).`,
          );
        } else {
          setSelectedTimezone(previous);
          setContextTimezone(previous === AUTO_TIMEZONE ? null : previous);
          toast.error("Failed to update display timezone.");
        }
      } catch (e: unknown) {
        setSelectedTimezone(previous);
        setContextTimezone(previous === AUTO_TIMEZONE ? null : previous);
        toast.error(e instanceof Error ? e.message : "Failed to update display timezone.");
      }
    });
  };

  const handleBadgeToggle = (repoId: string, checked: boolean) => {
    setRepositories((prev) =>
      prev.map((r) => (r.id === repoId ? { ...r, publicBadgeEnabled: checked } : r)),
    );
    startBadgeTransition(async () => {
      try {
        const res = await updateRepositoryPublicBadge(repoId, checked);
        if (res.success) {
          toast.success(checked ? "Public status badge enabled." : "Public status badge disabled.");
        } else {
          setRepositories((prev) =>
            prev.map((r) => (r.id === repoId ? { ...r, publicBadgeEnabled: !checked } : r)),
          );
          toast.error(res.error || "Failed to update badge setting.");
        }
      } catch (e: unknown) {
        setRepositories((prev) =>
          prev.map((r) => (r.id === repoId ? { ...r, publicBadgeEnabled: !checked } : r)),
        );
        toast.error(e instanceof Error ? e.message : "Failed to update badge setting.");
      }
    });
  };

  const handleRequestChangesOnCriticalToggle = (repoId: string, checked: boolean) => {
    setRepositories((prev) =>
      prev.map((r) => (r.id === repoId ? { ...r, requestChangesOnCritical: checked } : r)),
    );
    startBadgeTransition(async () => {
      try {
        const res = await updateRepositoryRequestChangesOnCritical(repoId, checked);
        if (res.success) {
          toast.success(
            checked
              ? "PR REQUEST_CHANGES review on CRITICAL findings enabled."
              : "PR REQUEST_CHANGES review on CRITICAL findings disabled.",
          );
        } else {
          setRepositories((prev) =>
            prev.map((r) => (r.id === repoId ? { ...r, requestChangesOnCritical: !checked } : r)),
          );
          toast.error(res.error || "Failed to update PR review setting.");
        }
      } catch (e: any) {
        setRepositories((prev) =>
          prev.map((r) => (r.id === repoId ? { ...r, requestChangesOnCritical: !checked } : r)),
        );
        toast.error(e.message || "Failed to update PR review setting.");
      }
    });
  };

  const handleCopyMarkdown = (markdown: string) => {
    if (navigator?.clipboard?.writeText) {
      navigator.clipboard.writeText(markdown);
      toast.success("Badge Markdown copied to clipboard!");
    }
  };

  const handleCodeScanningToggle = (repoId: string, checked: boolean) => {
    setRepositories((prev) =>
      prev.map((r) => (r.id === repoId ? { ...r, codeScanningEnabled: checked } : r)),
    );
    startBadgeTransition(async () => {
      try {
        const res = await updateRepositoryCodeScanning(repoId, checked);
        if (res.success) {
          toast.success(
            checked
              ? "Code scanning publishing enabled for repository."
              : "Code scanning publishing disabled for repository.",
          );
        } else {
          setRepositories((prev) =>
            prev.map((r) => (r.id === repoId ? { ...r, codeScanningEnabled: !checked } : r)),
          );
          toast.error(res.error || "Failed to update code scanning setting.");
        }
      } catch (e: any) {
        setRepositories((prev) =>
          prev.map((r) => (r.id === repoId ? { ...r, codeScanningEnabled: !checked } : r)),
        );
        toast.error(e.message || "Failed to update code scanning setting.");
      }
    });
  };

  const handlePresetToggle = (repoId: string, presetId: string, checked: boolean) => {
    const targetRepo = repositories.find((r) => r.id === repoId);
    const previousPresets = targetRepo?.enabledPresets ?? [];
    const nextPresets = checked
      ? Array.from(new Set([...previousPresets, presetId]))
      : previousPresets.filter((id) => id !== presetId);

    setRepositories((prev) =>
      prev.map((r) => (r.id === repoId ? { ...r, enabledPresets: nextPresets } : r)),
    );

    startBadgeTransition(async () => {
      try {
        const res = await updateRepositoryPresets(repoId, nextPresets);
        if (res.success) {
          if (res.enabledPresets) {
            setRepositories((prev) =>
              prev.map((r) =>
                r.id === repoId ? { ...r, enabledPresets: res.enabledPresets! } : r,
              ),
            );
          }
          const presetName = FRAMEWORK_PRESETS.find((p) => p.id === presetId)?.name ?? presetId;
          toast.success(
            checked ? `${presetName} enabled for repository.` : `${presetName} disabled.`,
          );
        } else {
          setRepositories((prev) =>
            prev.map((r) => (r.id === repoId ? { ...r, enabledPresets: previousPresets } : r)),
          );
          toast.error(res.error || "Failed to update framework preset.");
        }
      } catch (e: unknown) {
        setRepositories((prev) =>
          prev.map((r) => (r.id === repoId ? { ...r, enabledPresets: previousPresets } : r)),
        );
        toast.error(e instanceof Error ? e.message : "Failed to update framework preset.");
      }
    });
  };

  const handleSkipDraftsToggle = (repoId: string, checked: boolean) => {
    const prevRepo = repositories.find((r) => r.id === repoId);
    const previousValue = prevRepo?.skipDrafts ?? null;
    const previousEffective = prevRepo?.effectiveSettings?.skipDrafts;

    setRepositories((prev) =>
      prev.map((r) =>
        r.id === repoId
          ? {
              ...r,
              skipDrafts: checked,
              effectiveSettings: r.effectiveSettings
                ? {
                    ...r.effectiveSettings,
                    skipDrafts: { value: checked, source: "repository", isLocked: false },
                  }
                : undefined,
            }
          : r,
      ),
    );

    startBadgeTransition(async () => {
      try {
        const res = await updateRepositoryScanSkipSettings(repoId, { skipDrafts: checked });
        if (res.success) {
          toast.success(
            checked
              ? "Draft pull requests will be skipped until ready for review."
              : "Draft pull requests will be scanned on open and push.",
          );
        } else {
          setRepositories((prev) =>
            prev.map((r) =>
              r.id === repoId
                ? {
                    ...r,
                    skipDrafts: previousValue,
                    effectiveSettings:
                      r.effectiveSettings && previousEffective
                        ? { ...r.effectiveSettings, skipDrafts: previousEffective }
                        : r.effectiveSettings,
                  }
                : r,
            ),
          );
          toast.error(res.error || "Failed to update draft PR skip setting.");
        }
      } catch (e: unknown) {
        setRepositories((prev) =>
          prev.map((r) =>
            r.id === repoId
              ? {
                  ...r,
                  skipDrafts: previousValue,
                  effectiveSettings:
                    r.effectiveSettings && previousEffective
                      ? { ...r.effectiveSettings, skipDrafts: previousEffective }
                      : r.effectiveSettings,
                }
              : r,
          ),
        );
        toast.error(e instanceof Error ? e.message : "Failed to update draft PR skip setting.");
      }
    });
  };

  const handleSkipLabelToggle = (repoId: string, checked: boolean) => {
    const previousValue = repositories.find((r) => r.id === repoId)?.skipLabelEnabled ?? true;

    setRepositories((prev) =>
      prev.map((r) => (r.id === repoId ? { ...r, skipLabelEnabled: checked } : r)),
    );

    startBadgeTransition(async () => {
      try {
        const res = await updateRepositoryScanSkipSettings(repoId, {
          skipLabelEnabled: checked,
        });
        if (res.success) {
          toast.success(
            checked ? "Label-based PR skipping enabled." : "Label-based PR skipping disabled.",
          );
        } else {
          setRepositories((prev) =>
            prev.map((r) => (r.id === repoId ? { ...r, skipLabelEnabled: previousValue } : r)),
          );
          toast.error(res.error || "Failed to update skip label setting.");
        }
      } catch (e: unknown) {
        setRepositories((prev) =>
          prev.map((r) => (r.id === repoId ? { ...r, skipLabelEnabled: previousValue } : r)),
        );
        toast.error(e instanceof Error ? e.message : "Failed to update skip label setting.");
      }
    });
  };

  const handleCommentOnCleanToggle = (repoId: string, checked: boolean) => {
    const previousValue = repositories.find((r) => r.id === repoId)?.commentOnClean ?? true;

    setRepositories((prev) =>
      prev.map((r) => (r.id === repoId ? { ...r, commentOnClean: checked } : r)),
    );

    startBadgeTransition(async () => {
      try {
        const res = await updateRepositoryCommentOnClean(repoId, checked);
        if (res.success) {
          toast.success(
            checked
              ? "Clean scan PR comments enabled."
              : "Clean scan PR comments disabled (Check Run only).",
          );
        } else {
          setRepositories((prev) =>
            prev.map((r) => (r.id === repoId ? { ...r, commentOnClean: previousValue } : r)),
          );
          toast.error(res.error || "Failed to update clean comment setting.");
        }
      } catch (e: unknown) {
        setRepositories((prev) =>
          prev.map((r) => (r.id === repoId ? { ...r, commentOnClean: previousValue } : r)),
        );
        toast.error(e instanceof Error ? e.message : "Failed to update clean comment setting.");
      }
    });
  };

  const handleSkipLabelSave = (repoId: string) => {
    const rawLabel = (skipLabelInputs[repoId] ?? "skip-secureflow").trim();
    if (!rawLabel) {
      toast.error("Skip label cannot be empty.");
      return;
    }

    startBadgeTransition(async () => {
      try {
        const res = await updateRepositoryScanSkipSettings(repoId, { skipLabel: rawLabel });
        if (res.success && res.skipLabel) {
          setRepositories((prev) =>
            prev.map((r) => (r.id === repoId ? { ...r, skipLabel: res.skipLabel } : r)),
          );
          setSkipLabelInputs((prev) => ({ ...prev, [repoId]: res.skipLabel! }));
          toast.success(`Skip label updated to '${res.skipLabel}'.`);
        } else {
          toast.error(res.error || "Failed to update skip label.");
        }
      } catch (e: unknown) {
        toast.error(e instanceof Error ? e.message : "Failed to update skip label.");
      }
    });
  };

  const handleStatusLabelsToggle = (repoId: string, checked: boolean) => {
    const previousValue = repositories.find((r) => r.id === repoId)?.statusLabelsEnabled ?? false;

    setRepositories((prev) =>
      prev.map((r) => (r.id === repoId ? { ...r, statusLabelsEnabled: checked } : r)),
    );

    startBadgeTransition(async () => {
      try {
        const res = await updateRepositoryStatusLabels(repoId, checked);
        if (res.success) {
          toast.success(
            checked
              ? "Pull request status labels enabled."
              : "Pull request status labels disabled.",
          );
        } else {
          setRepositories((prev) =>
            prev.map((r) => (r.id === repoId ? { ...r, statusLabelsEnabled: previousValue } : r)),
          );
          toast.error(res.error || "Failed to update PR status labels setting.");
        }
      } catch (e: unknown) {
        setRepositories((prev) =>
          prev.map((r) => (r.id === repoId ? { ...r, statusLabelsEnabled: previousValue } : r)),
        );
        toast.error(e instanceof Error ? e.message : "Failed to update PR status labels setting.");
      }
    });
  };

  const handleCommitEmailToggle = (repoId: string, checked: boolean) => {
    const repo = repositories.find((r) => r.id === repoId);
    const previousValue = repo?.commitEmailCheckEnabled ?? false;

    setRepositories((prev) =>
      prev.map((r) => (r.id === repoId ? { ...r, commitEmailCheckEnabled: checked } : r)),
    );

    startBadgeTransition(async () => {
      try {
        const res = await updateRepositoryCommitEmailSettings(repoId, { enabled: checked });
        if (res.success) {
          toast.success(
            checked
              ? "Commit email privacy check enabled for public PRs."
              : "Commit email privacy check disabled.",
          );
        } else {
          setRepositories((prev) =>
            prev.map((r) =>
              r.id === repoId ? { ...r, commitEmailCheckEnabled: previousValue } : r,
            ),
          );
          toast.error(res.error || "Failed to update commit email privacy setting.");
        }
      } catch (e: unknown) {
        setRepositories((prev) =>
          prev.map((r) => (r.id === repoId ? { ...r, commitEmailCheckEnabled: previousValue } : r)),
        );
        toast.error(
          e instanceof Error ? e.message : "Failed to update commit email privacy setting.",
        );
      }
    });
  };

  const handleCommitEmailDomainsSave = (repoId: string) => {
    const rawText = commitEmailDomainInputs[repoId] ?? "";
    const parsedDomains = rawText
      .split(/[\s,;]+/)
      .map((d) => d.trim())
      .filter(Boolean);

    startBadgeTransition(async () => {
      try {
        const res = await updateRepositoryCommitEmailSettings(repoId, {
          allowedDomains: parsedDomains,
        });
        if (res.success) {
          const normalized = res.commitEmailAllowedDomains ?? [];
          setRepositories((prev) =>
            prev.map((r) =>
              r.id === repoId ? { ...r, commitEmailAllowedDomains: normalized } : r,
            ),
          );
          setCommitEmailDomainInputs((prev) => ({
            ...prev,
            [repoId]: normalized.join(", "),
          }));
          toast.success("Commit email allowlisted domains saved.");
        } else {
          toast.error(res.error || "Failed to save allowlisted email domains.");
        }
      } catch (e: unknown) {
        toast.error(e instanceof Error ? e.message : "Failed to save allowlisted email domains.");
      }
    });
  };

  // --- Baseline Scans state & handlers (#2011) ---
  const [isBaselinePending, startBaselineTransition] = useTransition();

  const handleBaselineToggle = (repoId: string, enabled: boolean) => {
    setRepositories((prev) =>
      prev.map((r) => (r.id === repoId ? { ...r, baselineScanEnabled: enabled } : r)),
    );
    startBaselineTransition(async () => {
      try {
        const res = await updateRepositoryBaselineConfig(repoId, { enabled });
        if (res.ok) {
          toast.success(
            enabled
              ? "Scheduled baseline scanning enabled."
              : "Scheduled baseline scanning disabled.",
          );
        } else {
          setRepositories((prev) =>
            prev.map((r) => (r.id === repoId ? { ...r, baselineScanEnabled: !enabled } : r)),
          );
          toast.error(res.error || "Failed to update baseline scan settings.");
        }
      } catch (err: any) {
        setRepositories((prev) =>
          prev.map((r) => (r.id === repoId ? { ...r, baselineScanEnabled: !enabled } : r)),
        );
        toast.error(err?.message || "Failed to update baseline scan settings.");
      }
    });
  };

  const handleBaselineFrequencyChange = (repoId: string, frequency: string) => {
    setRepositories((prev) =>
      prev.map((r) => (r.id === repoId ? { ...r, baselineFrequency: frequency } : r)),
    );
    startBaselineTransition(async () => {
      try {
        const res = await updateRepositoryBaselineConfig(repoId, { frequency });
        if (res.ok) {
          toast.success(`Baseline frequency updated to ${frequency}.`);
        } else {
          toast.error(res.error || "Failed to update baseline frequency.");
        }
      } catch (err: any) {
        toast.error(err?.message || "Failed to update baseline frequency.");
      }
    });
  };

  const handleBaselineFileLimitChange = (repoId: string, limit: number) => {
    setRepositories((prev) =>
      prev.map((r) => (r.id === repoId ? { ...r, baselineFileLimit: limit } : r)),
    );
    startBaselineTransition(async () => {
      try {
        const res = await updateRepositoryBaselineConfig(repoId, { fileLimit: limit });
        if (res.ok) {
          toast.success(`Baseline file limit set to ${limit} files.`);
        } else {
          toast.error(res.error || "Failed to update baseline file limit.");
        }
      } catch (err: any) {
        toast.error(err?.message || "Failed to update baseline file limit.");
      }
    });
  };

  const handleRunBaselineNow = (repoId: string) => {
    startBaselineTransition(async () => {
      try {
        toast.info("Starting baseline scan of default branch...");
        const res = await triggerRepositoryBaselineScan(repoId, { force: true });
        if (res.ok) {
          toast.success(
            "Baseline scan complete! Findings are tagged and available in the Baseline tab.",
          );
          setRepositories((prev) =>
            prev.map((r) =>
              r.id === repoId
                ? {
                    ...r,
                    lastBaselineScanAt: new Date(),
                    lastBaselineScanStatus: "COMPLETED",
                  }
                : r,
            ),
          );
        } else {
          toast.error(res.error || "Failed to execute baseline scan.");
        }
      } catch (err: any) {
        toast.error(err?.message || "Failed to execute baseline scan.");
      }
    });
  };

  return (
    <div className="space-y-8 w-full animate-in fade-in duration-700 max-w-4xl mx-auto">
      <div>
        <span className="text-sm font-medium uppercase tracking-widest text-primary">
          {t("eyebrow")}
        </span>
        <h1 className="mt-1 font-headline text-4xl font-extrabold tracking-tight">{t("title")}</h1>
        <p className="mt-2 max-w-2xl text-muted-foreground">{t("description")}</p>
      </div>

      {/* ── Dashboard Language (#2367) ── */}
      <Card className="glass-card">
        <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <CardTitle>{t("languageTitle")}</CardTitle>
            <CardDescription>{t("languageDesc")}</CardDescription>
          </div>
          <LanguageSwitcher />
        </CardHeader>
      </Card>

      {/* ── Inbound VCS Webhook Configuration (GitLab & Bitbucket) ── */}
      <WebhookConfigCard />

      {/* ── Multi-Channel Chat Alerts (Slack, Discord, Microsoft Teams) (#2357) ── */}
      <ChatAlertChannelsCard initialChannels={initialChatAlertChannels} />

      {/* ── On-Call Incident Escalation (PagerDuty & Opsgenie) (#2841) ── */}
      <IncidentAlertChannelsCard
        initialChannels={initialIncidentAlertChannels}
        canEdit={canEditSettings}
      />

      {/* ── Chat Alerts Integration (Slack & Discord) ── */}
      <Card className="glass-card">
        <CardHeader>
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-blue-500/10 rounded-lg">
                <MessageSquare className="w-5 h-5 text-blue-400" />
              </div>
              <div>
                <CardTitle>Chat Alerts (Slack & Discord)</CardTitle>
                <CardDescription>
                  Receive real-time alerts for newly introduced CRITICAL security findings in your
                  Slack or Discord channels.
                </CardDescription>
              </div>
            </div>
            {isSaved && (
              <Badge
                variant="outline"
                className="border-emerald-500/30 text-emerald-400 bg-emerald-500/10"
              >
                Webhook Configured
              </Badge>
            )}
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <label className="text-sm font-medium text-gray-200">
              Incoming Webhook URL (Slack or Discord)
            </label>
            <Input
              type="text"
              placeholder="https://hooks.slack.com/services/..."
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              disabled={!canManageWebhooks}
              className="font-mono text-sm"
              autoComplete="off"
            />
            <p className="text-xs text-muted-foreground">
              {isSaved ? (
                <span className="text-emerald-400/90 font-medium">
                  ✓ Webhook URL is stored securely encrypted. Enter a new URL above to update.
                </span>
              ) : (
                "Paste your Slack Incoming Webhook or Discord Webhook URL. Stored securely encrypted at rest."
              )}
            </p>
          </div>

          <div className="flex items-center gap-3 flex-wrap">
            <Button
              onClick={handleSave}
              disabled={!canManageWebhooks || isPending}
              className="gap-2"
            >
              <Save className="w-4 h-4" />
              {isPending ? "Saving..." : "Save Settings"}
            </Button>
            <Button
              variant="outline"
              onClick={handleTestSlack}
              disabled={!canManageWebhooks || isSlackTesting}
              className="gap-2"
            >
              <Send className="w-4 h-4" />
              {isSlackTesting ? "Sending..." : "Send Test Message / Test Webhook"}
            </Button>
            <Button
              variant="outline"
              onClick={handleCheckSlackInteractiveActions}
              disabled={!canManageWebhooks || isCheckingSlackInteractive}
              data-testid="check-slack-interactive-btn"
            >
              {isCheckingSlackInteractive ? "Checking..." : "Check Interactive Actions"}
            </Button>
          </div>

          <div className="rounded-lg border border-border/60 bg-muted/20 p-3 space-y-1.5 text-xs">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <span className="font-medium text-foreground">
                Slack Interactive Triage Actions Request URL
              </span>
              {slackInteractiveStatus?.checked && (
                <Badge
                  variant="outline"
                  className={
                    slackInteractiveStatus.enabled
                      ? "border-emerald-500/30 text-emerald-400 bg-emerald-500/10"
                      : "border-amber-500/30 text-amber-400 bg-amber-500/10"
                  }
                >
                  {slackInteractiveStatus.enabled
                    ? "Signing Secret Ready"
                    : "Signing Secret Missing"}
                </Badge>
              )}
            </div>
            <code className="block rounded bg-background/70 px-2.5 py-1.5 font-mono text-[11px] text-foreground break-all border border-border/50">
              {appOrigin
                ? `${appOrigin}/api/integrations/slack/actions`
                : "/api/integrations/slack/actions"}
            </code>
            <p className="text-muted-foreground">
              Configure this endpoint under Slack App &rarr; Interactivity &amp; Shortcuts to enable
              one-click Dismiss as FP, Assign to Me, and Create Issue buttons from Slack alerts.
            </p>
          </div>
        </CardContent>
      </Card>

      {/* ── Microsoft Teams Integration ── */}
      <Card className="glass-card">
        <CardHeader>
          <div className="flex items-center gap-3">
            <div className="p-2 bg-indigo-500/10 rounded-lg">
              <MessageSquare className="w-5 h-5 text-indigo-400" />
            </div>
            <div>
              <CardTitle>Microsoft Teams Integration</CardTitle>
              <CardDescription>
                Receive real-time notifications when a security scan ends as BLOCKED.
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <label className="text-sm font-medium text-gray-200">Incoming Webhook URL</label>
            <Input
              type="url"
              placeholder="https://outlook.office.com/webhook/..."
              value={teamsWebhookUrl}
              onChange={(e) => setTeamsWebhookUrl(e.target.value)}
              disabled={!canManageWebhooks}
              className="font-mono text-sm"
            />
            <p className="text-xs text-muted-foreground">
              Leave this blank to disable Microsoft Teams notifications.
            </p>
          </div>

          <div className="flex items-center gap-3">
            <Button
              onClick={handleSaveTeams}
              disabled={!canManageWebhooks || isTeamsPending}
              className="gap-2"
            >
              <Save className="w-4 h-4" />
              {isTeamsPending ? "Saving..." : "Save Teams Settings"}
            </Button>
            <Button
              variant="outline"
              onClick={handleTestTeams}
              disabled={!canManageWebhooks || isTeamsTesting || !teamsWebhookUrl}
              className="gap-2"
            >
              <Send className="w-4 h-4" />
              {isTeamsTesting ? "Testing..." : "Test Teams Webhook"}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* ── Voice Alerts ── */}
      <Card className="glass-card">
        <CardHeader>
          <div className="flex items-center gap-3">
            <div className="p-2 bg-red-500/10 rounded-lg">
              <Volume2 className="w-5 h-5 text-red-400" />
            </div>
            <div>
              <CardTitle>Voice Alerts</CardTitle>
              <CardDescription>
                Hear spoken audio alerts when CRITICAL or HIGH severity findings are detected or a
                deployment is blocked. Disabled by default — opt in to enable.
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <div className="flex items-center justify-between rounded-lg border border-border p-4">
            <div className="space-y-0.5">
              <p className="text-sm font-medium">Enable Voice Alerts</p>
              <p className="text-xs text-muted-foreground">
                Uses ElevenLabs text-to-speech to announce security alerts in your browser while the
                dashboard is open. Your browser must allow audio playback.
              </p>
            </div>
            <Switch
              checked={voiceAlertsEnabled}
              onCheckedChange={handleVoiceToggle}
              disabled={!canEditSettings || isVoicePending}
              aria-label="Enable voice alerts"
            />
          </div>
        </CardContent>
      </Card>

      {/* ── Outbound Webhooks ── */}
      <OutboundWebhooksCard
        initialWebhooks={initialOutboundWebhooks}
        canManage={canManageWebhooks}
      />

      {/* ── Weekly Security Digest ── */}
      <Card className="glass-card">
        <CardHeader>
          <div className="flex items-center gap-3">
            <div className="p-2 bg-purple-500/10 rounded-lg">
              <Mail className="w-5 h-5 text-purple-400" />
            </div>
            <div>
              <CardTitle>Weekly Security Digest</CardTitle>
              <CardDescription>
                Receive an automated weekly security briefing highlighting new and resolved
                vulnerabilities, repeat finding types, and blocked PRs across your repositories.
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <div className="flex items-center justify-between rounded-lg border border-border p-4">
            <div className="space-y-0.5">
              <p className="text-sm font-medium">Enable Weekly Email Digest</p>
              <p className="text-xs text-muted-foreground">
                Delivered once a week per user. For your privacy and security, raw code snippets and
                sensitive secrets are never included.
              </p>
            </div>
            <Switch
              checked={weeklyDigestEnabled}
              onCheckedChange={handleDigestToggle}
              disabled={!canEditSettings || isDigestPending}
              aria-label="Enable weekly security digest"
            />
          </div>
        </CardContent>
      </Card>

      {/* ── PR Comment Format (#2540) ── */}
      <Card className="glass-card" data-testid="pr-comment-format-card">
        <CardHeader>
          <div className="flex items-center gap-3">
            <div className="p-2 bg-primary/10 rounded-lg">
              <MessageSquare className="w-5 h-5 text-primary" />
            </div>
            <div>
              <CardTitle>PR Comment Format</CardTitle>
              <CardDescription>
                Choose how SecureFlow posts scan results on GitHub pull requests. Detailed mode is
                used by default.
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <div
            role="radiogroup"
            aria-label="PR Comment Format"
            className="grid grid-cols-1 md:grid-cols-2 gap-3"
          >
            <button
              type="button"
              role="radio"
              aria-checked={prCommentFormat === "detailed"}
              disabled={!canEditSettings || isCommentFormatPending}
              data-testid="pr-comment-format-detailed"
              onClick={() => handlePrCommentFormatChange("detailed")}
              className={`text-left rounded-lg border p-4 transition-colors focus:outline-none focus:ring-2 focus:ring-primary ${
                prCommentFormat === "detailed"
                  ? "border-primary bg-primary/10"
                  : "border-border hover:border-primary/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">Detailed (Default)</span>
                {prCommentFormat === "detailed" && (
                  <Badge variant="default" className="text-[10px]">
                    Active
                  </Badge>
                )}
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                Full security report with per-finding explanations, remediation suggestions, and
                inline PR comments.
              </p>
            </button>
            <button
              type="button"
              role="radio"
              aria-checked={prCommentFormat === "compact"}
              disabled={!canEditSettings || isCommentFormatPending}
              data-testid="pr-comment-format-compact"
              onClick={() => handlePrCommentFormatChange("compact")}
              className={`text-left rounded-lg border p-4 transition-colors focus:outline-none focus:ring-2 focus:ring-primary ${
                prCommentFormat === "compact"
                  ? "border-primary bg-primary/10"
                  : "border-border hover:border-primary/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">Compact</span>
                {prCommentFormat === "compact" && (
                  <Badge variant="default" className="text-[10px]">
                    Active
                  </Badge>
                )}
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                Counts per severity, the top finding, and a dashboard link. Never includes code
                snippets.
              </p>
            </button>
          </div>
        </CardContent>
      </Card>

      {/* ── Display Timezone Preference (#2590) ── */}
      <Card className="glass-card">
        <CardHeader>
          <div className="flex items-center gap-3">
            <div className="p-2 bg-primary/10 rounded-lg">
              <Globe className="w-5 h-5 text-primary" />
            </div>
            <div>
              <CardTitle>Display Timezone</CardTitle>
              <CardDescription>
                Choose the timezone used in timestamp tooltips across scans and Vault Logs. Defaults
                to your browser timezone ({browserTimezone}).
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col sm:flex-row sm:items-center gap-3">
            <label htmlFor="timezone-preference-select" className="text-sm font-medium shrink-0">
              Timezone
            </label>
            <select
              id="timezone-preference-select"
              data-testid="timezone-select"
              aria-label="Display Timezone"
              value={selectedTimezone}
              disabled={!canEditSettings || isTimezonePending}
              onChange={(e) => handleTimezoneChange(e.target.value)}
              className="w-full sm:max-w-md rounded-md border border-input bg-background px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-primary"
            >
              <option value={AUTO_TIMEZONE}>Auto (Browser default: {browserTimezone})</option>
              {selectedTimezone !== AUTO_TIMEZONE &&
                !COMMON_TIMEZONES.some((tz) => tz.value === selectedTimezone) && (
                  <option value={selectedTimezone}>{selectedTimezone}</option>
                )}
              {COMMON_TIMEZONES.map((tz) => (
                <option key={tz.value} value={tz.value}>
                  {tz.label}
                </option>
              ))}
            </select>
          </div>
        </CardContent>
      </Card>

      {/* ── In-App Notifications Preferences (#1979) ── */}
      <Card className="glass-card">
        <CardHeader>
          <div className="flex items-center gap-3">
            <div className="p-2 bg-blue-500/10 rounded-lg">
              <Bell className="w-5 h-5 text-blue-400" />
            </div>
            <div>
              <CardTitle>In-App Notifications</CardTitle>
              <CardDescription>
                Choose which activities trigger notifications in your dashboard header and
                notification center.
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between rounded-lg border border-border p-4">
            <div className="space-y-0.5">
              <p className="text-sm font-medium">Finding Assignments</p>
              <p className="text-xs text-muted-foreground">
                Notify me when a security finding is assigned to me.
              </p>
            </div>
            <Switch
              checked={notifPrefs.notifyOnAssignment}
              onCheckedChange={(checked) => handleNotifPrefToggle("notifyOnAssignment", checked)}
              disabled={isNotifPending}
              aria-label="Notify on finding assignments"
            />
          </div>

          <div className="flex items-center justify-between rounded-lg border border-border p-4">
            <div className="space-y-0.5">
              <p className="text-sm font-medium">Reviewer Note @Mentions</p>
              <p className="text-xs text-muted-foreground">
                Notify me when someone mentions me (@username) in a reviewer note.
              </p>
            </div>
            <Switch
              checked={notifPrefs.notifyOnMention}
              onCheckedChange={(checked) => handleNotifPrefToggle("notifyOnMention", checked)}
              disabled={isNotifPending}
              aria-label="Notify on reviewer note mentions"
            />
          </div>

          <div className="flex items-center justify-between rounded-lg border border-border p-4">
            <div className="space-y-0.5">
              <p className="text-sm font-medium">Dismissal Expirations</p>
              <p className="text-xs text-muted-foreground">
                Notify me when a finding dismissal I created is approaching its expiration date.
              </p>
            </div>
            <Switch
              checked={notifPrefs.notifyOnDismissalExpiry}
              onCheckedChange={(checked) =>
                handleNotifPrefToggle("notifyOnDismissalExpiry", checked)
              }
              disabled={isNotifPending}
              aria-label="Notify on dismissal expirations"
            />
          </div>
        </CardContent>
      </Card>

      {/* ── Repository Status Badges ── */}
      <Card className="glass-card">
        <CardHeader>
          <div className="flex items-center gap-3">
            <div className="p-2 bg-emerald-500/10 rounded-lg">
              <Shield className="w-5 h-5 text-emerald-400" />
            </div>
            <div>
              <CardTitle>Repository Status Badges</CardTitle>
              <CardDescription>
                Share your repository&apos;s real-time security posture in your README, and publish
                scan results to GitHub Code Scanning (Security tab).
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-6">
          {repositories.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No repositories connected yet. Sync your repositories from the overview dashboard to
              enable status badges.
            </p>
          ) : (
            repositories.map((repo) => {
              const badgePath = `/api/badge/${repo.fullName.split("/").map(encodeURIComponent).join("/")}`;
              const badgeUrl = `${appOrigin}${badgePath}`;
              const markdown = `[![SecureFlow Status](${badgeUrl})](${appOrigin || "/"})`;

              return (
                <div
                  key={repo.id}
                  className="flex flex-col gap-4 rounded-lg border border-border p-4 transition-all"
                >
                  <div className="flex items-center justify-between">
                    <p className="font-semibold text-sm">{repo.fullName}</p>
                  </div>

                  {/* Code Scanning */}
                  <div className="flex items-center justify-between border-t border-border/40 pt-3">
                    <div>
                      <p className="text-sm font-medium">
                        Publish findings to GitHub Code Scanning
                      </p>
                      <p className="text-xs text-muted-foreground">
                        {repo.codeScanningEnabled
                          ? "Publishing enabled — scan findings are uploaded to GitHub's Security tab (SARIF)"
                          : "Publishing disabled — scan findings stay in SecureFlow"}
                      </p>
                    </div>
                    <Switch
                      checked={repo.codeScanningEnabled}
                      onCheckedChange={(checked) => handleCodeScanningToggle(repo.id, checked)}
                      disabled={isBadgePending}
                      aria-label={`Toggle code scanning for ${repo.fullName}`}
                    />
                  </div>

                  {/* Opt-in PR Review Blocking on CRITICAL findings (#2728) */}
                  <div className="flex items-center justify-between border-t border-border/40 pt-3">
                    <div>
                      <p className="text-sm font-medium">
                        Request changes on CRITICAL findings (PR Review)
                      </p>
                      <p className="text-xs text-muted-foreground">
                        {repo.requestChangesOnCritical
                          ? "Enabled — submits a REQUEST_CHANGES review for CRITICAL findings and dismisses SecureFlow's review once resolved (requires pull_requests: write)"
                          : "Disabled by default — relies on Check Run status alone"}
                      </p>
                    </div>
                    <Switch
                      checked={repo.requestChangesOnCritical ?? false}
                      onCheckedChange={(checked) =>
                        handleRequestChangesOnCriticalToggle(repo.id, checked)
                      }
                      disabled={isBadgePending}
                      data-testid={`request-changes-critical-toggle-${repo.id}`}
                      aria-label={`Toggle request changes on CRITICAL findings for ${repo.fullName}`}
                    />
                  </div>

                  {repo.codeScanningEnabled && repo.codeScanningWarning && (
                    <div className="flex items-start gap-2 rounded-md bg-amber-500/10 border border-amber-500/20 p-3 text-amber-200 text-xs">
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                      <div>
                        <p className="font-medium">
                          Missing GitHub Permissions or Advanced Security
                        </p>
                        <p className="text-amber-300/80 mt-0.5">{repo.codeScanningWarning}</p>
                      </div>
                    </div>
                  )}

                  {/* Public Badge */}
                  <div className="flex items-center justify-between border-t border-border/40 pt-3">
                    <div>
                      <p className="text-sm font-medium">Public Status Badge</p>
                      <p className="text-xs text-muted-foreground">
                        {repo.publicBadgeEnabled
                          ? "Public badge enabled — shows latest scan status"
                          : "Public badge disabled — returns neutral unknown badge"}
                      </p>
                    </div>
                    <Switch
                      checked={repo.publicBadgeEnabled}
                      onCheckedChange={(checked) => handleBadgeToggle(repo.id, checked)}
                      disabled={isBadgePending}
                      aria-label={`Toggle public badge for ${repo.fullName}`}
                    />
                  </div>

                  {repo.publicBadgeEnabled && (
                    <div className="mt-2 space-y-3 rounded-md bg-muted/40 p-3">
                      <div className="flex items-center gap-3">
                        <span className="text-xs font-medium text-muted-foreground">Preview:</span>
                        {/* eslint-disable-next-line @next/next/no-img-element */}
                        <img src={badgeUrl} alt={`${repo.fullName} badge`} className="h-5" />
                      </div>
                      <div className="flex items-center gap-2">
                        <Input
                          readOnly
                          value={markdown}
                          className="font-mono text-xs bg-background/50 h-8"
                        />
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-8 gap-1.5 shrink-0"
                          onClick={() => handleCopyMarkdown(markdown)}
                        >
                          <Copy className="w-3.5 h-3.5" />
                          Copy Markdown
                        </Button>
                      </div>
                    </div>
                  )}

                  {/* Pull Request Status Labels (#2727) */}
                  <div className="flex items-center justify-between border-t border-border/40 pt-3">
                    <div>
                      <p className="text-sm font-medium">Pull Request Status Labels</p>
                      <p className="text-xs text-muted-foreground">
                        {repo.statusLabelsEnabled
                          ? "Enabled — applies secureflow: blocked, secureflow: warnings, or secureflow: clean to scanned PRs"
                          : "Disabled by default — relies on Check Run status without adding PR labels"}
                      </p>
                    </div>
                    <Switch
                      checked={repo.statusLabelsEnabled ?? false}
                      onCheckedChange={(checked) => handleStatusLabelsToggle(repo.id, checked)}
                      disabled={isBadgePending}
                      data-testid={`status-labels-toggle-${repo.id}`}
                      aria-label={`Toggle PR status labels for ${repo.fullName}`}
                    />
                  </div>

                  {/* Commit Email Privacy Check (#3001) */}
                  <div className="flex flex-col gap-2 border-t border-border/40 pt-3">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-sm font-medium">Commit Email Privacy Check</p>
                        <p className="text-xs text-muted-foreground">
                          {repo.commitEmailCheckEnabled
                            ? "Enabled — flags non-noreply personal author/committer emails on public PRs (private repos skipped)"
                            : "Disabled by default — opt in to warn contributors before personal commit emails merge into public history"}
                        </p>
                      </div>
                      <Switch
                        checked={repo.commitEmailCheckEnabled ?? false}
                        onCheckedChange={(checked) => handleCommitEmailToggle(repo.id, checked)}
                        disabled={isBadgePending}
                        data-testid={`commit-email-privacy-toggle-${repo.id}`}
                        aria-label={`Toggle commit email privacy check for ${repo.fullName}`}
                      />
                    </div>
                    <div className="flex flex-col sm:flex-row sm:items-center gap-2 pt-1">
                      <Input
                        value={commitEmailDomainInputs[repo.id] ?? ""}
                        onChange={(e) =>
                          setCommitEmailDomainInputs((prev) => ({
                            ...prev,
                            [repo.id]: e.target.value,
                          }))
                        }
                        placeholder="Allowed domains (e.g. acme.com, corp.example.org)"
                        disabled={isBadgePending}
                        className="h-8 text-xs"
                        data-testid={`commit-email-domains-input-${repo.id}`}
                        aria-label={`Allowlisted email domains for ${repo.fullName}`}
                      />
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => handleCommitEmailDomainsSave(repo.id)}
                        disabled={isBadgePending}
                        data-testid={`commit-email-domains-save-${repo.id}`}
                      >
                        Save Domains
                      </Button>
                    </div>
                  </div>

                  {/* Scheduled Baseline Security Scan (#2011) */}
                  <div className="flex flex-col gap-3 border-t border-border/40 pt-3">
                    <div className="flex items-center justify-between">
                      <div>
                        <div className="flex items-center gap-2">
                          <p className="text-sm font-medium">Scheduled Baseline Security Scans</p>
                          <Badge
                            variant="outline"
                            className="text-[10px] bg-purple-500/10 text-purple-400 border-purple-500/30"
                          >
                            BASELINE
                          </Badge>
                        </div>
                        <p className="text-xs text-muted-foreground">
                          Scan the default branch in bounded chunks for pre-existing
                          vulnerabilities, secrets, and misconfigurations without blocking pull
                          requests.
                        </p>
                      </div>
                      <Switch
                        checked={repo.baselineScanEnabled ?? false}
                        onCheckedChange={(checked) => handleBaselineToggle(repo.id, checked)}
                        disabled={isBaselinePending}
                        aria-label={`Toggle baseline scans for ${repo.fullName}`}
                      />
                    </div>

                    {repo.baselineScanEnabled && (
                      <div className="rounded-md bg-muted/30 border border-border/50 p-3 space-y-3">
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <div className="space-y-1">
                            <label className="text-xs font-medium text-muted-foreground">
                              Scan Frequency
                            </label>
                            <select
                              value={repo.baselineFrequency ?? "weekly"}
                              onChange={(e) =>
                                handleBaselineFrequencyChange(repo.id, e.target.value)
                              }
                              disabled={isBaselinePending}
                              aria-label={`Baseline frequency for ${repo.fullName}`}
                              className="w-full text-xs bg-background border border-border rounded px-2.5 py-1.5 focus:outline-none focus:ring-1 focus:ring-primary"
                            >
                              <option value="weekly">Weekly (Recommended)</option>
                              <option value="daily">Daily</option>
                              <option value="monthly">Monthly</option>
                            </select>
                          </div>

                          <div className="space-y-1">
                            <label className="text-xs font-medium text-muted-foreground">
                              File Limit (1 - 200)
                            </label>
                            <Input
                              type="number"
                              min={1}
                              max={200}
                              value={repo.baselineFileLimit ?? 50}
                              onChange={(e) =>
                                handleBaselineFileLimitChange(
                                  repo.id,
                                  parseInt(e.target.value, 10) || 50,
                                )
                              }
                              disabled={isBaselinePending}
                              aria-label={`Baseline file limit for ${repo.fullName}`}
                              className="h-8 text-xs font-mono"
                            />
                          </div>
                        </div>

                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-t border-border/40 pt-2 text-xs">
                          <div className="text-muted-foreground flex items-center gap-1.5">
                            <Calendar className="w-3.5 h-3.5 text-primary" />
                            <span>
                              {repo.lastBaselineScanAt ? (
                                <>
                                  Last scanned: <TimeAgo date={repo.lastBaselineScanAt} />
                                </>
                              ) : (
                                "Never scanned"
                              )}
                            </span>
                            {repo.lastBaselineScanStatus && (
                              <Badge variant="outline" className="text-[10px] py-0 px-1">
                                {repo.lastBaselineScanStatus}
                              </Badge>
                            )}
                          </div>

                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => handleRunBaselineNow(repo.id)}
                            disabled={isBaselinePending}
                            className="h-7 text-xs gap-1.5 self-start sm:self-auto"
                            aria-label={`Run baseline scan now for ${repo.fullName}`}
                          >
                            <Play className="w-3 h-3 text-purple-400" />
                            {isBaselinePending ? "Scanning..." : "Run Baseline Scan Now"}
                          </Button>
                        </div>
                      </div>
                    )}
                  </div>

                  {/* Pull Request Scan Skip Rules (#2369) */}
                  <div className="border-t border-border/40 pt-3 space-y-3">
                    <div>
                      <p className="text-sm font-medium">Pull Request Scan Filters</p>
                      <p className="text-xs text-muted-foreground">
                        Skip work-in-progress draft pull requests (until marked ready for review) or
                        PRs carrying a skip label, posting a neutral check run explaining why.
                      </p>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      <div className="flex items-start justify-between gap-3 rounded-md border border-border/60 bg-muted/20 p-3">
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-semibold">Skip Draft Pull Requests</span>
                            {repo.effectiveSettings?.skipDrafts.isLocked && (
                              <Badge
                                variant="outline"
                                className="text-[10px] py-0 px-1.5 text-amber-400 border-amber-500/30 gap-1"
                              >
                                <Lock className="w-2.5 h-2.5" />
                                Locked
                              </Badge>
                            )}
                          </div>
                          <p className="text-[11px] text-muted-foreground leading-snug">
                            Defer LLM scans until a PR transitions via <code>ready_for_review</code>
                            .
                          </p>
                        </div>
                        <Switch
                          checked={
                            typeof repo.skipDrafts === "boolean"
                              ? repo.skipDrafts
                              : (repo.effectiveSettings?.skipDrafts.value ?? false)
                          }
                          onCheckedChange={(checked) => handleSkipDraftsToggle(repo.id, checked)}
                          disabled={isBadgePending || repo.effectiveSettings?.skipDrafts.isLocked}
                          data-testid={`skip-drafts-toggle-${repo.id}`}
                          aria-label={`Skip draft pull requests for ${repo.fullName}`}
                        />
                      </div>

                      <div className="space-y-2 rounded-md border border-border/60 bg-muted/20 p-3">
                        <div className="flex items-start justify-between gap-3">
                          <div className="space-y-0.5">
                            <span className="text-xs font-semibold">Skip PRs with Skip Label</span>
                            <p className="text-[11px] text-muted-foreground leading-snug">
                              Skip PRs carrying this label (or <code>secureflow-skip</code>);
                              removing it and pushing triggers a scan.
                            </p>
                          </div>
                          <Switch
                            checked={repo.skipLabelEnabled ?? true}
                            onCheckedChange={(checked) => handleSkipLabelToggle(repo.id, checked)}
                            disabled={isBadgePending}
                            data-testid={`skip-label-toggle-${repo.id}`}
                            aria-label={`Skip labeled pull requests for ${repo.fullName}`}
                          />
                        </div>
                        {(repo.skipLabelEnabled ?? true) && (
                          <div className="flex items-center gap-2 pt-1">
                            <Input
                              value={
                                skipLabelInputs[repo.id] ?? repo.skipLabel ?? "skip-secureflow"
                              }
                              onChange={(e) =>
                                setSkipLabelInputs((prev) => ({
                                  ...prev,
                                  [repo.id]: e.target.value,
                                }))
                              }
                              aria-label={`Skip label name for ${repo.fullName}`}
                              data-testid={`skip-label-input-${repo.id}`}
                              className="h-8 text-xs font-mono"
                              placeholder="skip-secureflow"
                            />
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => handleSkipLabelSave(repo.id)}
                              disabled={isBadgePending}
                              data-testid={`skip-label-save-${repo.id}`}
                              className="h-8 text-xs shrink-0"
                            >
                              Save
                            </Button>
                          </div>
                        )}
                      </div>

                      <div className="md:col-span-2 flex items-start justify-between gap-3 rounded-md border border-border/60 bg-muted/20 p-3">
                        <div className="space-y-0.5">
                          <span className="text-xs font-semibold">Comment on Clean Scans</span>
                          <p className="text-[11px] text-muted-foreground leading-snug">
                            Post a PR summary comment when a scan finds zero vulnerabilities. When
                            off, clean scans only update the Check Run (and update any earlier
                            findings comment).
                          </p>
                        </div>
                        <Switch
                          checked={repo.commentOnClean ?? true}
                          onCheckedChange={(checked) =>
                            handleCommentOnCleanToggle(repo.id, checked)
                          }
                          disabled={isBadgePending}
                          data-testid={`comment-on-clean-toggle-${repo.id}`}
                          aria-label={`Comment on clean scans for ${repo.fullName}`}
                        />
                      </div>
                    </div>
                  </div>

                  {/* Framework Policy Presets (#2166) */}
                  <div className="border-t border-border/40 pt-3 space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <p className="text-sm font-medium flex items-center gap-1.5">
                          <Shield className="w-4 h-4 text-cyan-400" />
                          Framework Policy Presets
                        </p>
                        <p className="text-xs text-muted-foreground">
                          Enable or disable curated framework-specific security rules independently
                          for this repository. Can also be configured in{" "}
                          <code className="font-mono">.secureflow.json</code>.
                        </p>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                      {FRAMEWORK_PRESETS.map((preset) => {
                        const enabled = (repo.enabledPresets ?? []).includes(preset.id);
                        return (
                          <div
                            key={preset.id}
                            className="flex items-start justify-between gap-3 rounded-md border border-border/60 bg-muted/20 p-2.5"
                          >
                            <div className="space-y-0.5 min-w-0">
                              <div className="flex items-center gap-1.5 flex-wrap">
                                <span className="text-xs font-semibold">{preset.name}</span>
                                <Badge
                                  variant="outline"
                                  className="text-[10px] font-mono py-0 px-1.5"
                                >
                                  {preset.framework}
                                </Badge>
                                <Badge
                                  variant="secondary"
                                  className="text-[10px] font-mono py-0 px-1.5"
                                >
                                  {preset.policies.length} rules
                                </Badge>
                              </div>
                              <p className="text-[11px] text-muted-foreground leading-snug">
                                {preset.description}
                              </p>
                            </div>
                            <Switch
                              checked={enabled}
                              onCheckedChange={(checked) =>
                                handlePresetToggle(repo.id, preset.id, checked)
                              }
                              disabled={isBadgePending}
                              data-testid={`preset-toggle-${repo.id}-${preset.id}`}
                              aria-label={`Toggle ${preset.name} for ${repo.fullName}`}
                            />
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  {/* Effective Security & Governance Baseline Settings (#2010) */}
                  {repo.effectiveSettings && (
                    <div className="border-t border-border/40 pt-3 space-y-3">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <Sliders className="w-4 h-4 text-primary" />
                          <p className="text-sm font-medium">
                            Effective Security &amp; Gate Settings
                          </p>
                        </div>
                        <span className="text-xs text-muted-foreground">
                          Hierarchical resolution with locked baseline enforcement
                        </span>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                        {/* Gate Block On */}
                        <div className="rounded-md border border-border/60 bg-muted/20 p-2.5 space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-medium text-muted-foreground">
                              Gate Block Severity
                            </span>
                            <SettingSourceBadge
                              source={repo.effectiveSettings.gateBlockOn.source}
                              isLocked={repo.effectiveSettings.gateBlockOn.isLocked}
                            />
                          </div>
                          <div className="font-mono text-sm font-semibold">
                            {repo.effectiveSettings.gateBlockOn.value}
                          </div>
                        </div>

                        {/* Gate Review On */}
                        <div className="rounded-md border border-border/60 bg-muted/20 p-2.5 space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-medium text-muted-foreground">
                              Gate Review Severity
                            </span>
                            <SettingSourceBadge
                              source={repo.effectiveSettings.gateReviewOn.source}
                              isLocked={repo.effectiveSettings.gateReviewOn.isLocked}
                            />
                          </div>
                          <div className="font-mono text-sm font-semibold">
                            {repo.effectiveSettings.gateReviewOn.value}
                          </div>
                        </div>

                        {/* Min Comment Confidence */}
                        <div className="rounded-md border border-border/60 bg-muted/20 p-2.5 space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-medium text-muted-foreground">
                              Confidence Threshold
                            </span>
                            <SettingSourceBadge
                              source={repo.effectiveSettings.minCommentConfidence.source}
                              isLocked={repo.effectiveSettings.minCommentConfidence.isLocked}
                            />
                          </div>
                          <div className="font-mono text-sm font-semibold">
                            {repo.effectiveSettings.minCommentConfidence.value}
                          </div>
                        </div>

                        {/* Blocking Confidence Filter */}
                        {(repo.effectiveSettings.filterBlocking ||
                          repo.effectiveSettings.minBlockingConfidence) && (
                          <div className="rounded-md border border-border/60 bg-muted/20 p-2.5 space-y-1.5">
                            <div className="flex items-center justify-between">
                              <span className="text-xs font-medium text-muted-foreground">
                                Blocking Confidence
                              </span>
                              <SettingSourceBadge
                                source={
                                  repo.effectiveSettings.filterBlocking?.source ??
                                  repo.effectiveSettings.minBlockingConfidence?.source ??
                                  "built-in"
                                }
                                isLocked={Boolean(
                                  repo.effectiveSettings.filterBlocking?.isLocked ||
                                  repo.effectiveSettings.minBlockingConfidence?.isLocked,
                                )}
                              />
                            </div>
                            <div className="font-mono text-sm font-semibold">
                              {repo.effectiveSettings.filterBlocking?.value
                                ? `Minimum ${repo.effectiveSettings.minBlockingConfidence?.value ?? repo.effectiveSettings.minCommentConfidence.value}`
                                : "All confidences block"}
                            </div>
                          </div>
                        )}

                        {/* Include Defaults */}
                        <div className="rounded-md border border-border/60 bg-muted/20 p-2.5 space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-medium text-muted-foreground">
                              Default Rules
                            </span>
                            <SettingSourceBadge
                              source={repo.effectiveSettings.includeDefaults.source}
                              isLocked={repo.effectiveSettings.includeDefaults.isLocked}
                            />
                          </div>
                          <div className="font-mono text-sm font-semibold">
                            {repo.effectiveSettings.includeDefaults.value ? "Included" : "Excluded"}
                          </div>
                        </div>

                        {/* Skip Drafts */}
                        <div className="rounded-md border border-border/60 bg-muted/20 p-2.5 space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-medium text-muted-foreground">
                              Skip Draft PRs
                            </span>
                            <SettingSourceBadge
                              source={repo.effectiveSettings.skipDrafts.source}
                              isLocked={repo.effectiveSettings.skipDrafts.isLocked}
                            />
                          </div>
                          <div className="font-mono text-sm font-semibold">
                            {repo.effectiveSettings.skipDrafts.value ? "Enabled" : "Disabled"}
                          </div>
                        </div>

                        {/* Skip Authors */}
                        <div className="rounded-md border border-border/60 bg-muted/20 p-2.5 space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-medium text-muted-foreground">
                              Skip Authors
                            </span>
                            <SettingSourceBadge
                              source={repo.effectiveSettings.skipAuthors.source}
                              isLocked={repo.effectiveSettings.skipAuthors.isLocked}
                            />
                          </div>
                          <div
                            className="font-mono text-xs font-semibold truncate"
                            title={repo.effectiveSettings.skipAuthors.value.join(", ") || "None"}
                          >
                            {repo.effectiveSettings.skipAuthors.value.length > 0
                              ? repo.effectiveSettings.skipAuthors.value.join(", ")
                              : "None"}
                          </div>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </CardContent>
      </Card>

      {/* Enterprise SSO (SAML 2.0 / OIDC) (#2834) */}
      <SsoConfigCard initialConfig={initialSsoConfig} canEdit={canEditSettings} />

      {/* Dismissal Approval Policy (#3004) */}
      <DismissalApprovalPolicyCard
        initialPolicy={initialDismissalPolicy}
        initialCandidates={initialApproverCandidates}
        canEdit={canEditSettings}
      />

      {/* Personal API Tokens (#1867) */}
      <ApiTokensCard initialTokens={initialApiTokens} canManage={canManageTokens} />

      {/* Remediation Calendar Feed (.ics) (#3077) */}
      <RemediationCalendarCard initialStatus={initialCalendarFeedStatus} />

      {/* Active Sessions & Device Sign-Out (#2729) */}
      <ActiveSessionsCard initialSessions={initialSessions} />

      {/* Privacy & Self-Service Account Export / Deletion (#2409) */}
      <PrivacyCard accountName={accountName} />
    </div>
  );
}
