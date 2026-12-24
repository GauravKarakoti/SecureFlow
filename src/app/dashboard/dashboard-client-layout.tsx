"use client";

import { useState } from "react";
import { DashboardSidebar, DashboardHeader, MobileDrawer } from "@/components/dashboard-nav";
import { DashboardFooter } from "@/components/dashboard-footer";
import { useSession } from "next-auth/react";
import { VoiceAlertProvider } from "@/components/audio/voice-alert-provider";
import { CommandPalette } from "@/components/command-palette";
import { SessionIdleGuard } from "@/components/auth/session-idle-guard";
import { TimezoneProvider } from "@/components/timezone-provider";
import type { WhatsNewState } from "@/lib/changelog";

export function DashboardClientLayout({
  children,
  voiceAlertsEnabled,
  initialTimezone = null,
  initialWhatsNew,
  idleTimeoutMs,
  warningDurationMs,
}: {
  children: React.ReactNode;
  voiceAlertsEnabled: boolean;
  initialTimezone?: string | null;
  initialWhatsNew?: WhatsNewState;
  idleTimeoutMs?: number;
  warningDurationMs?: number;
}) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const { data: session } = useSession();

  return (
    <TimezoneProvider initialTimezone={initialTimezone}>
      <VoiceAlertProvider voiceAlertsEnabled={voiceAlertsEnabled}>
        <SessionIdleGuard idleTimeoutMs={idleTimeoutMs} warningDurationMs={warningDurationMs} />
        <div className="flex min-h-screen w-full max-w-full overflow-x-clip bg-background text-foreground">
          <a
            href="#main-content"
            className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:start-3 focus:z-[100] focus:px-4 focus:py-2 focus:rounded-md focus:bg-primary focus:text-primary-foreground focus:font-semibold focus:shadow-lg focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2"
          >
            Skip to main content
          </a>

          {/* Desktop Sidebar */}
          <DashboardSidebar />

          {/* Mobile Slide-out Drawer */}
          <MobileDrawer open={drawerOpen} onClose={() => setDrawerOpen(false)} />

          {/* Global Command Palette (Ctrl/Cmd + K) */}
          <CommandPalette />

          {/* Main Content */}
          <div className="flex-1 flex flex-col min-w-0">
            <DashboardHeader
              user={session?.user}
              menuOpen={drawerOpen}
              onMenuClick={() => setDrawerOpen(true)}
              initialWhatsNew={initialWhatsNew}
            />
            <main
              id="main-content"
              tabIndex={-1}
              className="flex-1 min-w-0 p-3 sm:p-6 lg:p-8 overflow-y-auto overflow-x-clip focus:outline-none"
            >
              {children}
            </main>
            <DashboardFooter />
          </div>
        </div>
      </VoiceAlertProvider>
    </TimezoneProvider>
  );
}
