"use server";

import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { can } from "@/lib/auth/permissions";
import { getOrganizationSsoConfig, type OrganizationSsoConfigView } from "@/lib/auth/sso";

export async function getSsoConfigAction(
  organizationSlug = "default",
): Promise<OrganizationSsoConfigView | null> {
  const session = await auth();
  if (!session?.user?.id) return null;

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "settings:read")) {
    return null;
  }

  try {
    return await getOrganizationSsoConfig(organizationSlug);
  } catch {
    return null;
  }
}
