import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { getChangelogEntries, getLatestChangelogVersion } from "@/lib/changelog";
import { getWhatsNewForUser } from "@/lib/actions/changelog";
import WhatsNewHistoryClient from "./whats-new-client";

export const dynamic = "force-dynamic";

export const metadata = {
  title: "What's New | SecureFlow",
  description: "Release history for SecureFlow rules, scanner updates, and security features.",
};

export default async function WhatsNewPage() {
  const session = await auth();
  if (!session?.user?.id) {
    redirect("/api/auth/signin");
  }

  const entries = getChangelogEntries();
  const state = await getWhatsNewForUser(session.user.id);
  const latestVersion = state.latestVersion || getLatestChangelogVersion(entries);

  return (
    <WhatsNewHistoryClient
      entries={entries}
      latestVersion={latestVersion}
      lastSeenVersion={state.lastSeenVersion}
    />
  );
}
