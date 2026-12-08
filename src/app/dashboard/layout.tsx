import { DashboardClientLayout } from "./dashboard-client-layout";
import { getTimezonePreference, getVoiceAlerts } from "@/lib/actions/settings";
import { resolveIdleTimeoutConfig } from "@/lib/auth/idle-timeout";

export default async function DashboardLayout({ children }: { children: React.ReactNode }) {
  const [voiceAlertsEnabled, initialTimezone] = await Promise.all([
    getVoiceAlerts(),
    getTimezonePreference(),
  ]);
  const { idleTimeoutMs, warningDurationMs } = resolveIdleTimeoutConfig();

  return (
    <DashboardClientLayout
      voiceAlertsEnabled={voiceAlertsEnabled}
      initialTimezone={initialTimezone}
      idleTimeoutMs={idleTimeoutMs}
      warningDurationMs={warningDurationMs}
    >
      {children}
    </DashboardClientLayout>
  );
}
