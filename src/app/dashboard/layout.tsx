import { DashboardClientLayout } from "./dashboard-client-layout";
import { getTimezonePreference, getVoiceAlerts } from "@/lib/actions/settings";
import { getWhatsNewForUser } from "@/lib/actions/changelog";
import { resolveIdleTimeoutConfig } from "@/lib/auth/idle-timeout";

export default async function DashboardLayout({ children }: { children: React.ReactNode }) {
  const [voiceAlertsEnabled, initialTimezone, initialWhatsNew] = await Promise.all([
    getVoiceAlerts(),
    getTimezonePreference(),
    getWhatsNewForUser(),
  ]);
  const { idleTimeoutMs, warningDurationMs } = resolveIdleTimeoutConfig();

  return (
    <DashboardClientLayout
      voiceAlertsEnabled={voiceAlertsEnabled}
      initialTimezone={initialTimezone}
      initialWhatsNew={initialWhatsNew}
      idleTimeoutMs={idleTimeoutMs}
      warningDurationMs={warningDurationMs}
    >
      {children}
    </DashboardClientLayout>
  );
}
