import { NextResponse } from "next/server";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { listUserSessions, revokeAllUserSessions } from "@/lib/auth/sessions";

export const dynamic = "force-dynamic";

export async function GET() {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const currentSessionId = (session as { sessionId?: string | null }).sessionId ?? null;
  const sessions = await listUserSessions(session.user.id, { currentSessionId });

  return NextResponse.json({
    currentSessionId,
    sessions: sessions.map((item) => ({
      ...item,
      createdAt: item.createdAt instanceof Date ? item.createdAt.toISOString() : item.createdAt,
      lastSeenAt: item.lastSeenAt instanceof Date ? item.lastSeenAt.toISOString() : item.lastSeenAt,
      expires: item.expires instanceof Date ? item.expires.toISOString() : item.expires,
    })),
  });
}

export async function handleRevokeAllSessions() {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const result = await revokeAllUserSessions(session.user.id);

  if (typeof (prisma as any)?.auditLog?.create === "function") {
    try {
      await prisma.auditLog.create({
        data: sanitizeAuditLogInput({
          userId: session.user.id,
          action: "SESSION_REVOKED_ALL",
          resource: "auth:sessions",
          decision: "PASS",
          metadata: { revokedCount: result.revokedCount },
        }),
      });
    } catch {
      // Non-fatal
    }
  }

  return NextResponse.json({
    success: true,
    revokedCount: result.revokedCount,
    revokedCurrent: result.revokedCurrent,
  });
}

export async function DELETE() {
  return handleRevokeAllSessions();
}
