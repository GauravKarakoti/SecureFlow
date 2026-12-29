"use server";

import { auth } from "@/auth";
import { revalidatePath } from "next/cache";
import {
  createSuppressionRule,
  updateSuppressionRule,
  renewSuppressionRule,
  deleteSuppressionRule,
  getSuppressionRulesWithStats,
  type CreateSuppressionRuleInput,
  type UpdateSuppressionRuleInput,
} from "@/lib/suppression-rules/service";
import {
  confirmDismissalPatternSuggestion,
  rejectDismissalPatternSuggestion,
} from "@/lib/triage/pattern-suggestion-service";
import type { ConfirmSuggestionInput } from "@/lib/triage/pattern-suggestions";
import { getUserRole } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";

/**
 * Asserts that the current session belongs to an authenticated OWNER or ADMIN.
 * Viewers, triagers, legacy USERs, and unauthenticated callers are rejected.
 */
async function requireAdminSession() {
  const session = await auth();
  if (!session?.user) {
    throw new Error("Forbidden: Admin role required to manage suppression rules.");
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  const role = getUserRole(effectiveUser);
  if (role !== "OWNER" && role !== "ADMIN") {
    throw new Error("Forbidden: Admin role required to manage suppression rules.");
  }

  return session.user;
}

export async function getSuppressionRulesAction() {
  await requireAdminSession();
  return await getSuppressionRulesWithStats();
}

export async function createSuppressionRuleAction(input: CreateSuppressionRuleInput) {
  const adminUser = await requireAdminSession();

  if (!input.name || input.name.trim().length === 0) {
    throw new Error("Rule name is required.");
  }
  if (!input.reason || input.reason.trim().length === 0) {
    throw new Error("Suppression reason is required.");
  }
  if (!input.scope || !["ALL", "SELECTED"].includes(input.scope)) {
    throw new Error("Valid scope ('ALL' or 'SELECTED') is required.");
  }

  const result = await createSuppressionRule(input, adminUser.id);
  revalidatePath("/admin/suppression-rules");
  return result;
}

export async function updateSuppressionRuleAction(
  id: string,
  input: UpdateSuppressionRuleInput,
  previousExpiresAt?: Date | null,
) {
  const adminUser = await requireAdminSession();

  if (!id) {
    throw new Error("Rule ID is required.");
  }

  const result = await updateSuppressionRule(id, input, adminUser.id, previousExpiresAt);
  if (!result)
    return { error: "This rule expired or changed. Refresh the list before editing it." };
  revalidatePath("/admin/suppression-rules");
  return result;
}

export async function renewSuppressionRuleAction(id: string, expiryDate: string) {
  const adminUser = await requireAdminSession();
  if (!id) throw new Error("Rule ID is required.");

  const now = new Date();
  if (typeof expiryDate !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(expiryDate)) {
    return { error: "Choose a future expiry date (UTC)." };
  }
  const expiresAt = new Date(expiryDate);
  if (
    !Number.isFinite(expiresAt.getTime()) ||
    expiresAt.toISOString().slice(0, 10) !== expiryDate ||
    expiresAt <= now
  ) {
    return { error: "Choose a future expiry date (UTC)." };
  }

  const result = await renewSuppressionRule(id, expiresAt, now, adminUser.id);
  if (!result) return { error: "This rule is no longer expired. Refresh the list and try again." };
  revalidatePath("/admin/suppression-rules");
  return result;
}

export async function deleteSuppressionRuleAction(id: string) {
  const adminUser = await requireAdminSession();

  if (!id) {
    throw new Error("Rule ID is required.");
  }

  const result = await deleteSuppressionRule(id, adminUser.id);
  revalidatePath("/admin/suppression-rules");
  return result;
}

export async function confirmPatternSuggestionAction(input: ConfirmSuggestionInput) {
  const adminUser = await requireAdminSession();
  const result = await confirmDismissalPatternSuggestion({
    ...input,
    maintainerId: adminUser.id,
  });
  if (!result.ok) {
    return { error: result.error };
  }
  revalidatePath("/admin/suppression-rules");
  return result;
}

export async function rejectPatternSuggestionAction(input: {
  signature: string;
  reason?: string;
  ruleKey?: string;
  pathPattern?: string;
  repositoryIds?: string[];
}) {
  const adminUser = await requireAdminSession();
  const result = await rejectDismissalPatternSuggestion({
    ...input,
    maintainerId: adminUser.id,
  });
  if (!result.ok) {
    return { error: result.error };
  }
  revalidatePath("/admin/suppression-rules");
  return result;
}
