import { auth } from "@/auth";
import { can, getUserRole } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { redirect } from "next/navigation";
import { getWebhookSecuritySummary } from "@/lib/security/webhook-rejection-events";
import SecurityEventsClient from "./security-events-client";

export const dynamic = "force-dynamic";

export default async function AdminSecurityPage() {
  const session = await auth();
  const effectiveUser = await resolveUserWithOrgRole(session?.user);
  const role = getUserRole(effectiveUser);

  if (
    !session?.user ||
    (role !== "OWNER" && role !== "ADMIN") ||
    !can(effectiveUser, null, "webhooks:read")
  ) {
    redirect("/");
  }

  const summary = await getWebhookSecuritySummary({ limit: 50 });
  const serializedSummary = {
    ...summary,
    recentEvents: summary.recentEvents.map((event) => ({
      ...event,
      createdAt: event.createdAt instanceof Date ? event.createdAt.toISOString() : event.createdAt,
    })),
  };

  return <SecurityEventsClient initialSummary={serializedSummary} />;
}
