"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { assertCan, can } from "@/lib/auth/permissions";
import {
  getOrganizationSsoConfig,
  testSsoConnection,
  upsertOrganizationSsoConfig,
  type OrganizationSsoConfigInput,
  type OrganizationSsoConfigView,
  type SsoConnectionTestResult,
} from "@/lib/auth/sso";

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

export async function saveSsoConfigAction(
  input: OrganizationSsoConfigInput,
): Promise<{ success: boolean; config?: OrganizationSsoConfigView; error?: string }> {
  const session = await auth();
  if (!session?.user?.id) {
    return { success: false, error: "Unauthorized" };
  }

  try {
    const effectiveUser = await resolveUserWithOrgRole(session.user);
    assertCan(effectiveUser, null, "settings:edit");

    const config = await upsertOrganizationSsoConfig(input, session.user.id);
    revalidatePath("/dashboard/settings");
    revalidatePath("/login");
    return { success: true, config };
  } catch (err: unknown) {
    return {
      success: false,
      error: err instanceof Error ? err.message : "Failed to save SSO configuration.",
    };
  }
}

export async function testSsoConnectionAction(
  input: OrganizationSsoConfigInput,
): Promise<SsoConnectionTestResult> {
  const session = await auth();
  if (!session?.user?.id) {
    return { ok: false, message: "Unauthorized" };
  }

  try {
    const effectiveUser = await resolveUserWithOrgRole(session.user);
    assertCan(effectiveUser, null, "settings:edit");
    return await testSsoConnection(input, session.user.id);
  } catch (err: unknown) {
    return {
      ok: false,
      message: err instanceof Error ? err.message : "Failed to test SSO connection.",
    };
  }
}
