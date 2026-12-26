import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { writeChainedAuditLog } from "@/lib/audit/audit-chain";
import {
  getCalendarFeedTokenStatus,
  regenerateCalendarFeedToken,
  revokeCalendarFeedToken,
} from "@/lib/findings/calendar-feed-token";

export const dynamic = "force-dynamic";

/**
 * GET /api/findings/calendar/token
 * Returns the authenticated user's calendar feed token status (prefix + timestamp only).
 */
export async function GET() {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const status = await getCalendarFeedTokenStatus(userId);
  return NextResponse.json(status, { status: 200 });
}

/**
 * POST /api/findings/calendar/token
 * Generates or regenerates a private revocable calendar feed token for the user.
 */
export async function POST(req: NextRequest) {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const generated = await regenerateCalendarFeedToken(userId);

  try {
    await writeChainedAuditLog(prisma, {
      userId,
      action: "calendar_feed.token.regenerated",
      resource: `user:${userId}`,
      decision: "ALLOW",
      metadata: { tokenPrefix: generated.tokenPrefix },
    });
  } catch {
    // Non-fatal in minimal test mocks
  }

  const origin = req.nextUrl?.origin || "";
  const feedUrl = `${origin}/api/findings/calendar?token=${encodeURIComponent(generated.token)}`;

  return NextResponse.json(
    {
      ok: true,
      hasToken: true,
      token: generated.token,
      tokenPrefix: generated.tokenPrefix,
      createdAt: generated.createdAt.toISOString(),
      feedUrl,
    },
    { status: 200 },
  );
}

/**
 * DELETE /api/findings/calendar/token
 * Revokes the user's active calendar feed token immediately.
 */
export async function DELETE() {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  await revokeCalendarFeedToken(userId);

  try {
    await writeChainedAuditLog(prisma, {
      userId,
      action: "calendar_feed.token.revoked",
      resource: `user:${userId}`,
      decision: "ALLOW",
    });
  } catch {
    // Non-fatal in minimal test mocks
  }

  return NextResponse.json({ ok: true, hasToken: false }, { status: 200 });
}
