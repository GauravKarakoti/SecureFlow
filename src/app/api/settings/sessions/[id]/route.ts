import { NextResponse } from "next/server";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { revokeUserSession } from "@/lib/auth/sessions";

export const dynamic = "force-dynamic";

export async function DELETE(_req: Request, context: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await context.params;
  const sessionId = decodeURIComponent(id || "").trim();
  if (!sessionId) {
    return NextResponse.json({ error: "Session ID is required" }, { status: 400 });
  }

  const currentSessionId = (session as { sessionId?: string | null }).sessionId ?? null;
  const result = await revokeUserSession(session.user.id, sessionId, { currentSessionId });

  if (!result.revoked) {
    return NextResponse.json({ error: "Session not found or already revoked" }, { status: 404 });
  }

  if (typeof (prisma as any)?.auditLog?.create === "function") {
    try {
      await prisma.auditLog.create({
        data: sanitizeAuditLogInput({
          userId: session.user.id,
          action: "SESSION_REVOKED",
          resource: "auth:session",
          decision: "PASS",
          metadata: { revokedCurrent: result.revokedCurrent },
        }),
      });
    } catch {
      // Non-fatal
    }
  }

  return NextResponse.json({
    success: true,
    revokedCurrent: result.revokedCurrent,
  });
}
