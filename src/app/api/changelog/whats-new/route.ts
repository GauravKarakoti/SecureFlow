import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { getWhatsNewForUser } from "@/lib/actions/changelog";

export const dynamic = "force-dynamic";

/**
 * GET /api/changelog/whats-new
 *
 * Returns unread changelog entries newer than the authenticated user's
 * `lastSeenChangelogVersion`. New users on first login receive zero unread entries.
 */
export async function GET() {
  const session = await auth();
  const userId = session?.user?.id;

  if (!userId) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const state = await getWhatsNewForUser(userId);
  return NextResponse.json(
    {
      latestVersion: state.latestVersion,
      lastSeenVersion: state.lastSeenVersion,
      unreadEntries: state.unreadEntries,
      unreadCount: state.unreadCount,
      hasUnread: state.hasUnread,
    },
    { status: 200 },
  );
}
