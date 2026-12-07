import { DashboardClientLayout } from "./dashboard-client-layout";
import { getVoiceAlerts } from "@/lib/actions/settings";
import { resolveIdleTimeoutConfig } from "@/lib/auth/idle-timeout";

export default async function DashboardLayout({ children }: { children: React.ReactNode }) {
  const voiceAlertsEnabled = await getVoiceAlerts();
  const { idleTimeoutMs, warningDurationMs } = resolveIdleTimeoutConfig();

  return (
    <DashboardClientLayout
      voiceAlertsEnabled={voiceAlertsEnabled}
      idleTimeoutMs={idleTimeoutMs}
      warningDurationMs={warningDurationMs}
    >
      {children}
    </DashboardClientLayout>
  );
}
