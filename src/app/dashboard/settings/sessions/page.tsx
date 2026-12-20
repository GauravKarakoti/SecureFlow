import Link from "next/link";
import { redirect } from "next/navigation";
import { ArrowLeft } from "lucide-react";
import { auth } from "@/auth";
import { listUserSessions } from "@/lib/auth/sessions";
import ActiveSessionsCard from "@/components/settings/active-sessions-card";

export const dynamic = "force-dynamic";

export default async function SessionsSettingsPage() {
  const session = await auth();
  if (!session?.user?.id) {
    redirect("/api/auth/signin");
  }

  const currentSessionId = (session as { sessionId?: string | null }).sessionId ?? null;
  const sessions = await listUserSessions(session.user.id, { currentSessionId });

  return (
    <div className="container mx-auto py-8 px-4 max-w-4xl space-y-6">
      <div>
        <Link
          href="/dashboard/settings"
          className="inline-flex items-center text-sm font-medium text-muted-foreground hover:text-foreground transition-colors"
        >
          <ArrowLeft className="w-4 h-4 mr-2" />
          Back to Settings
        </Link>
        <h1 className="mt-3 text-2xl font-bold tracking-tight">Device Sessions</h1>
        <p className="text-sm text-muted-foreground mt-1">
          View where your account is signed in and immediately revoke lost or unrecognized devices.
        </p>
      </div>

      <ActiveSessionsCard initialSessions={sessions} showStandaloneLink={false} />
    </div>
  );
}
