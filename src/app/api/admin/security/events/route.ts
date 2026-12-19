import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { can, getUserRole } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { getWebhookSecuritySummary } from "@/lib/security/webhook-rejection-events";

export const dynamic = "force-dynamic";

export async function GET() {
  const session = await auth();
  const effectiveUser = await resolveUserWithOrgRole(session?.user);
  const role = getUserRole(effectiveUser);

  if (
    !session?.user ||
    (role !== "OWNER" && role !== "ADMIN") ||
    !can(effectiveUser, null, "webhooks:read")
  ) {
    return NextResponse.json(
      { error: "Forbidden: Admin or Owner role required to view security events" },
      { status: 403 },
    );
  }

  const summary = await getWebhookSecuritySummary({ limit: 50 });
  return NextResponse.json({
    ...summary,
    recentEvents: summary.recentEvents.map((e) => ({
      ...e,
      createdAt: e.createdAt instanceof Date ? e.createdAt.toISOString() : e.createdAt,
    })),
  });
}
