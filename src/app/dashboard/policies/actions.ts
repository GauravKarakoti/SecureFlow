"use server";

import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { revalidatePath } from "next/cache";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import {
  TOGGLE_ERRORS,
  normalizeToggleInput,
  type TogglePolicyResult,
} from "@/lib/policies/toggle";
import { invalidatePolicyCache } from "@/lib/policies/policy-cache";
import { can } from "@/lib/auth/permissions";
import {
  createPolicySchema,
  deletePolicySchema,
  editPolicySchema,
  extractPolicyFieldErrors,
  rollbackPolicySchema,
  type PolicyFieldErrors,
} from "@/lib/policies/versioning";
import { isBuiltInPolicyName } from "@/lib/policies/built-in";
import {
  POLICY_SEVERITY_OVERRIDE_ACTION,
  POLICY_SEVERITY_RESET_ACTION,
  overridePolicySeveritySchema,
  resetPolicySeveritySchema,
  resolveEffectivePolicySeverity,
  type PolicySeverityOverrideResult,
} from "@/lib/policies/severity-override";
import { toStoredSeverity, type StoredSeverity } from "@/lib/severity";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import {
  POLICY_ENFORCEMENT_MODE_ACTION,
  resolveEffectiveEnforcementMode,
  setPolicyEnforcementModeSchema,
  type PolicyEnforcementMode,
  type PolicyEnforcementResult,
} from "@/lib/policies/enforcement-mode";

/**
 * Enable or disable one policy rule for the signed-in user.
 *
 * These toggles decide which rules are compiled into the guardrail that gates
 * pull requests (`ArmorIQService.compileToArmorIQPolicy` in `page.tsx`), so
 * four things about the previous thirty-line version mattered (#660):
 *
 * 1. It took the *previous* state and wrote `!currentState`, discarding the
 *    state the user actually asked for. See `@/lib/policies/toggle` — a
 *    double-click wrote the same value twice and the switch silently
 *    disagreed with the database.
 * 2. `if (!session?.user?.id) return;` returned `undefined`, exactly like the
 *    success path, so an expired session looked like a save that worked.
 * 3. `formData.get("templateId") as string` asserted away `null`, so a missing
 *    field reached Prisma as a foreign-key violation thrown out of a server
 *    action.
 * 4. Nothing was written to `AuditLog`, while triage, repository sync and every
 *    admin action are recorded. Turning off the rule that blocks critical
 *    findings is a security decision, and there was no way to tell afterwards
 *    whether it had been off at the time, or turned off, or by whom.
 */
export async function togglePolicy(input: unknown): Promise<TogglePolicyResult> {
  const session = await auth();
  if (!session?.user?.id) {
    return { ok: false, error: TOGGLE_ERRORS.unauthenticated };
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:toggle")) {
    return {
      ok: false,
      error: "Permission denied: You do not have permission to modify policies.",
    };
  }
  const userId = session.user.id;

  const parsed = normalizeToggleInput(input);
  if (!parsed) {
    return { ok: false, error: TOGGLE_ERRORS.invalidInput };
  }

  const { templateId, isActive } = parsed;

  // Confirm the template exists before upserting, so a stale or bogus id
  // returns a message rather than a foreign-key violation. The name is needed
  // for the audit entry anyway, so this costs nothing extra.
  const template = await prisma.policyTemplate.findUnique({
    where: { id: templateId },
    select: {
      id: true,
      name: true,
      description: true,
      severity: true,
      action: true,
      rules: true,
      helpUrl: true,
      guidance: true,
    },
  });

  if (!template) {
    return { ok: false, error: TOGGLE_ERRORS.notFound };
  }

  try {
    await prisma.$transaction(async (tx: any) => {
      await tx.userPolicyToggle.upsert({
        where: {
          userId_policyTemplateId: {
            userId,
            policyTemplateId: templateId,
          },
        },
        // The desired state, written directly. Applying the same request twice
        // now lands on the same value instead of flipping back and forth.
        update: { isActive },
        create: {
          userId,
          policyTemplateId: templateId,
          isActive,
        },
      });

      await tx.auditLog.create({
        data: sanitizeAuditLogInput({
          userId,
          action: "POLICY_TOGGLE",
          resource: `policy:${template.name}`,
          decision: isActive ? "ENABLED" : "DISABLED",
          metadata: {
            policyTemplateId: template.id,
            policyName: template.name,
            severity: template.severity,
            isActive,
          },
        }),
      });

      if (tx.policyVersion && typeof tx.policyVersion.create === "function") {
        const latestVersion =
          typeof tx.policyVersion.findFirst === "function"
            ? await tx.policyVersion.findFirst({
                where: { policyTemplateId: templateId },
                orderBy: { versionNumber: "desc" },
                select: { versionNumber: true },
              })
            : null;
        const nextVersionNumber = (latestVersion?.versionNumber ?? 0) + 1;
        await tx.policyVersion.create({
          data: {
            policyTemplateId: templateId,
            userId,
            versionNumber: nextVersionNumber,
            name: template.name,
            description: template.description ?? "",
            severity: template.severity as any,
            action: template.action ?? "REVIEW REQUIRED",
            rules: template.rules ?? [],
            ...(template.helpUrl !== undefined ? { helpUrl: template.helpUrl } : {}),
            ...(template.guidance !== undefined ? { guidance: template.guidance } : {}),
            isActive,
            changeType: "TOGGLE",
          },
        });
      }
    });
  } catch (err) {
    console.error("[Policies] Failed to toggle rule:", (err as Error)?.message);
    return { ok: false, error: TOGGLE_ERRORS.failed };
  }

  revalidatePath("/dashboard/policies");
  revalidatePath("/dashboard/audit");

  // Invalidate the Redis policy cache so the next scan picks up the change
  // immediately rather than waiting for the TTL to expire.
  await invalidatePolicyCache(userId);

  return { ok: true, isActive };
}

export interface CreatePolicyResult {
  ok: boolean;
  error?: string;
  fieldErrors?: PolicyFieldErrors;
  templateId?: string;
  versionNumber?: number;
}

/**
 * Create a custom policy template along with the caller's initial toggle,
 * version 1 PolicyVersion snapshot, and audit log entry (#2407).
 */
export async function createPolicy(input: unknown): Promise<CreatePolicyResult> {
  const session = await auth();
  if (!session?.user?.id) {
    return { ok: false, error: "Your session has expired. Sign in again to create policies." };
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:edit")) {
    return {
      ok: false,
      error: "Permission denied: You do not have permission to create policies.",
    };
  }
  const userId = session.user.id;

  const parsed = createPolicySchema.safeParse(input);
  if (!parsed.success) {
    const fieldErrors = extractPolicyFieldErrors(parsed.error.issues);
    return {
      ok: false,
      error: parsed.error.issues[0]?.message || "Invalid policy data.",
      fieldErrors,
    };
  }

  const {
    name,
    description,
    severity,
    action,
    rules,
    enabled,
    enforcementMode,
    complianceTags,
    helpUrl,
    guidance,
  } = parsed.data;

  try {
    const created = await prisma.$transaction(async (tx: any) => {
      const existing =
        typeof tx.policyTemplate.findFirst === "function"
          ? await tx.policyTemplate.findFirst({
              where: { name: { equals: name, mode: "insensitive" } },
              select: { id: true },
            })
          : null;
      if (existing) {
        throw new Error("POLICY_ALREADY_EXISTS");
      }

      const template = await tx.policyTemplate.create({
        data: {
          name,
          description,
          severity: severity as any,
          action,
          enforcementMode: enforcementMode as any,
          rules: rules as any,
          complianceTags,
          isDefault: enabled,
          helpUrl: helpUrl ?? null,
          guidance: guidance ?? null,
        },
      });

      await tx.userPolicyToggle.upsert({
        where: {
          userId_policyTemplateId: {
            userId,
            policyTemplateId: template.id,
          },
        },
        update: { isActive: enabled, enforcementMode: enforcementMode as any },
        create: {
          userId,
          policyTemplateId: template.id,
          isActive: enabled,
          enforcementMode: enforcementMode as any,
        },
      });

      if (tx.policyVersion && typeof tx.policyVersion.create === "function") {
        await tx.policyVersion.create({
          data: {
            policyTemplateId: template.id,
            userId,
            versionNumber: 1,
            name: template.name,
            description: template.description,
            severity: template.severity as any,
            action: template.action,
            rules: template.rules,
            ...(template.helpUrl !== undefined ? { helpUrl: template.helpUrl } : {}),
            ...(template.guidance !== undefined ? { guidance: template.guidance } : {}),
            isActive: enabled,
            changeType: "CREATE",
          },
        });
      }

      if (tx.auditLog && typeof tx.auditLog.create === "function") {
        await tx.auditLog.create({
          data: sanitizeAuditLogInput({
            userId,
            action: "POLICY_CREATE",
            resource: `policy:${template.name}`,
            decision: "CREATED",
            metadata: {
              policyTemplateId: template.id,
              policyName: template.name,
              severity: template.severity,
              enabled,
              versionNumber: 1,
            },
          }),
        });
      }

      return { templateId: template.id, versionNumber: 1 };
    });

    revalidatePath("/dashboard/policies");
    revalidatePath("/dashboard/audit");
    await invalidatePolicyCache(userId);

    return { ok: true, ...created };
  } catch (err: any) {
    if (err?.message === "POLICY_ALREADY_EXISTS") {
      const duplicateMsg = `A policy named "${name}" already exists.`;
      return {
        ok: false,
        error: duplicateMsg,
        fieldErrors: { name: duplicateMsg },
      };
    }
    console.error("[Policies] Failed to create policy:", err?.message || err);
    return { ok: false, error: "Failed to create policy. Please try again." };
  }
}

export interface DeletePolicyResult {
  ok: boolean;
  error?: string;
}

/**
 * Delete a custom policy template (and its cascaded toggles/versions) and log to AuditLog (#2506).
 * Built-in policy templates cannot be deleted; they can only be toggled or edited.
 */
export async function deletePolicy(input: unknown): Promise<DeletePolicyResult> {
  const session = await auth();
  if (!session?.user?.id) {
    return { ok: false, error: "Your session has expired. Sign in again to delete policies." };
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:edit")) {
    return {
      ok: false,
      error: "Permission denied: You do not have permission to delete policies.",
    };
  }
  const userId = session.user.id;

  const parsed = deletePolicySchema.safeParse(input);
  if (!parsed.success) {
    return { ok: false, error: parsed.error.issues[0]?.message || "Invalid delete request." };
  }

  const { templateId } = parsed.data;

  try {
    await prisma.$transaction(async (tx: any) => {
      const template = await tx.policyTemplate.findUnique({
        where: { id: templateId },
        select: { id: true, name: true, severity: true },
      });

      if (!template) {
        throw new Error("POLICY_NOT_FOUND");
      }

      if (isBuiltInPolicyName(template.name)) {
        throw new Error("CANNOT_DELETE_BUILTIN");
      }

      await tx.policyTemplate.delete({
        where: { id: templateId },
      });

      if (tx.auditLog && typeof tx.auditLog.create === "function") {
        await tx.auditLog.create({
          data: sanitizeAuditLogInput({
            userId,
            action: "POLICY_DELETE",
            resource: `policy:${template.name}`,
            decision: "DELETED",
            metadata: {
              policyTemplateId: template.id,
              policyName: template.name,
              severity: template.severity,
            },
          }),
        });
      }
    });

    revalidatePath("/dashboard/policies");
    revalidatePath("/dashboard/audit");
    await invalidatePolicyCache(userId);

    return { ok: true };
  } catch (err: any) {
    if (err?.message === "POLICY_NOT_FOUND") {
      return { ok: false, error: "That policy no longer exists." };
    }
    if (err?.message === "CANNOT_DELETE_BUILTIN") {
      return { ok: false, error: "Built-in policy templates cannot be deleted." };
    }
    console.error("[Policies] Failed to delete policy:", err?.message || err);
    return { ok: false, error: "Failed to delete policy. Please try again." };
  }
}

export interface EditPolicyResult {
  ok: boolean;
  error?: string;
  fieldErrors?: PolicyFieldErrors;
  versionNumber?: number;
}

/**
 * Edit a policy's description and severity.
 * Atomically updates the policy template, records a new immutable PolicyVersion row,
 * invalidates policy cache, and logs to AuditLog.
 */
export async function editPolicy(input: unknown): Promise<EditPolicyResult> {
  const session = await auth();
  if (!session?.user?.id) {
    return { ok: false, error: "Your session has expired. Sign in again to edit policies." };
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:edit")) {
    return { ok: false, error: "Permission denied: You do not have permission to edit policies." };
  }
  const userId = session.user.id;

  const parsed = editPolicySchema.safeParse(input);
  if (!parsed.success) {
    const fieldErrors = extractPolicyFieldErrors(parsed.error.issues);
    return {
      ok: false,
      error: parsed.error.issues[0]?.message || "Invalid policy edit data.",
      fieldErrors,
    };
  }

  const { templateId, description, severity, action, helpUrl, guidance } = parsed.data;

  try {
    const versionNumber = await prisma.$transaction(async (tx: any) => {
      const template = await tx.policyTemplate.findUnique({
        where: { id: templateId },
      });

      if (!template) {
        throw new Error("POLICY_NOT_FOUND");
      }

      // Determine next version number for this template. If an older/seeded template has no
      // version history yet, preserve the pre-edit snapshot as version 1 before saving the edit.
      const latestVersion = await tx.policyVersion.findFirst({
        where: { policyTemplateId: templateId },
        orderBy: { versionNumber: "desc" },
        select: { versionNumber: true },
      });

      let nextVersionNumber = (latestVersion?.versionNumber ?? 0) + 1;

      if (!latestVersion) {
        await tx.policyVersion.create({
          data: {
            policyTemplateId: templateId,
            userId,
            versionNumber: 1,
            name: template.name,
            description: template.description,
            severity: template.severity as any,
            action: template.action,
            rules: template.rules,
            ...(template.helpUrl !== undefined ? { helpUrl: template.helpUrl } : {}),
            ...(template.guidance !== undefined ? { guidance: template.guidance } : {}),
            changeType: "BASELINE",
          },
        });
        nextVersionNumber = 2;
      }

      const resolvedHelpUrl = helpUrl !== undefined ? helpUrl : template.helpUrl;
      const resolvedGuidance = guidance !== undefined ? guidance : template.guidance;

      // Update the template
      await tx.policyTemplate.update({
        where: { id: templateId },
        data: {
          description,
          severity: severity as any,
          ...(action ? { action } : {}),
          ...(helpUrl !== undefined ? { helpUrl } : {}),
          ...(guidance !== undefined ? { guidance } : {}),
        },
      });

      // Record immutable edit version
      await tx.policyVersion.create({
        data: {
          policyTemplateId: templateId,
          userId,
          versionNumber: nextVersionNumber,
          name: template.name,
          description,
          severity: severity as any,
          action: action || template.action,
          rules: template.rules,
          ...(resolvedHelpUrl !== undefined ? { helpUrl: resolvedHelpUrl } : {}),
          ...(resolvedGuidance !== undefined ? { guidance: resolvedGuidance } : {}),
          changeType: "EDIT",
        },
      });

      // Audit log entry
      if (tx.auditLog && typeof tx.auditLog.create === "function") {
        await tx.auditLog.create({
          data: sanitizeAuditLogInput({
            userId,
            action: "POLICY_EDIT",
            resource: `policy:${template.name}`,
            decision: "UPDATED",
            metadata: {
              policyTemplateId: template.id,
              policyName: template.name,
              versionNumber: nextVersionNumber,
              oldSeverity: template.severity,
              newSeverity: severity,
            },
          }),
        });
      }

      return nextVersionNumber;
    });

    revalidatePath("/dashboard/policies");
    revalidatePath("/dashboard/audit");
    await invalidatePolicyCache(userId);

    return { ok: true, versionNumber };
  } catch (err: any) {
    if (err?.message === "POLICY_NOT_FOUND") {
      return { ok: false, error: "That policy no longer exists." };
    }
    console.error("[Policies] Failed to edit policy:", err?.message || err);
    return { ok: false, error: "Failed to update policy. Please try again." };
  }
}

export interface RollbackPolicyResult {
  ok: boolean;
  error?: string;
  versionNumber?: number;
}

/**
 * Rollback a policy to a previous version.
 * Does not delete or rewrite history: restores the content by creating a new version
 * and records an audit log entry.
 */
export async function rollbackPolicy(input: unknown): Promise<RollbackPolicyResult> {
  const session = await auth();
  if (!session?.user?.id) {
    return { ok: false, error: "Your session has expired. Sign in again to rollback policies." };
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:edit")) {
    return {
      ok: false,
      error: "Permission denied: You do not have permission to rollback policies.",
    };
  }
  const userId = session.user.id;

  const parsed = rollbackPolicySchema.safeParse(input);
  if (!parsed.success) {
    return { ok: false, error: "Invalid rollback request." };
  }

  const { templateId, versionId } = parsed.data;

  try {
    const nextVersionNumber = await prisma.$transaction(async (tx: any) => {
      const template = await tx.policyTemplate.findUnique({
        where: { id: templateId },
      });

      if (!template) {
        throw new Error("POLICY_NOT_FOUND");
      }

      // Security check: users can only see and restore versions of their own / accessible policies
      const targetVersion = await tx.policyVersion.findUnique({
        where: { id: versionId },
      });

      if (!targetVersion || targetVersion.policyTemplateId !== templateId) {
        throw new Error("VERSION_NOT_FOUND");
      }

      // Check if user has access to this policy via userPolicyToggle or ownership
      const userToggle = await tx.userPolicyToggle.findFirst({
        where: { userId, policyTemplateId: templateId },
      });

      // If user hasn't toggled yet, ensure the template is accessible to them
      if (!userToggle && !template.isDefault) {
        // Also check if user was the creator/editor of any version
        const userHasVersion = await tx.policyVersion.findFirst({
          where: { userId, policyTemplateId: templateId },
        });
        if (!userHasVersion) {
          throw new Error("FORBIDDEN");
        }
      }

      const latestVersion = await tx.policyVersion.findFirst({
        where: { policyTemplateId: templateId },
        orderBy: { versionNumber: "desc" },
        select: { versionNumber: true },
      });

      const newVersionNum = (latestVersion?.versionNumber ?? 0) + 1;

      // Update template with restored version's properties
      await tx.policyTemplate.update({
        where: { id: templateId },
        data: {
          description: targetVersion.description,
          severity: targetVersion.severity,
          action: targetVersion.action,
          rules: targetVersion.rules,
          ...(targetVersion.helpUrl !== undefined ? { helpUrl: targetVersion.helpUrl } : {}),
          ...(targetVersion.guidance !== undefined ? { guidance: targetVersion.guidance } : {}),
        },
      });

      // Create a brand new version representing the restoration (history is never rewritten!)
      await tx.policyVersion.create({
        data: {
          policyTemplateId: templateId,
          userId,
          versionNumber: newVersionNum,
          name: targetVersion.name,
          description: targetVersion.description,
          severity: targetVersion.severity,
          action: targetVersion.action,
          rules: targetVersion.rules,
          ...(targetVersion.helpUrl !== undefined ? { helpUrl: targetVersion.helpUrl } : {}),
          ...(targetVersion.guidance !== undefined ? { guidance: targetVersion.guidance } : {}),
          ...(typeof targetVersion.isActive === "boolean"
            ? { isActive: targetVersion.isActive }
            : {}),
          changeType: "RESTORE",
        },
      });

      if (
        typeof targetVersion.isActive === "boolean" &&
        tx.userPolicyToggle &&
        typeof tx.userPolicyToggle.upsert === "function"
      ) {
        await tx.userPolicyToggle.upsert({
          where: {
            userId_policyTemplateId: {
              userId,
              policyTemplateId: templateId,
            },
          },
          update: { isActive: targetVersion.isActive },
          create: {
            userId,
            policyTemplateId: templateId,
            isActive: targetVersion.isActive,
          },
        });
      }

      // Audit log entry
      if (tx.auditLog && typeof tx.auditLog.create === "function") {
        await tx.auditLog.create({
          data: sanitizeAuditLogInput({
            userId,
            action: "POLICY_ROLLBACK",
            resource: `policy:${template.name}`,
            decision: "RESTORED",
            metadata: {
              policyTemplateId: template.id,
              policyName: template.name,
              restoredFromVersionNumber: targetVersion.versionNumber,
              newVersionNumber: newVersionNum,
            },
          }),
        });
      }

      return newVersionNum;
    });

    revalidatePath("/dashboard/policies");
    revalidatePath("/dashboard/audit");
    await invalidatePolicyCache(userId);

    return { ok: true, versionNumber: nextVersionNumber };
  } catch (err: any) {
    if (err?.message === "POLICY_NOT_FOUND" || err?.message === "VERSION_NOT_FOUND") {
      return { ok: false, error: "The requested policy or version could not be found." };
    }
    if (err?.message === "FORBIDDEN") {
      return { ok: false, error: "You do not have permission to restore this policy." };
    }
    console.error("[Policies] Failed to rollback policy:", err?.message || err);
    return { ok: false, error: "Failed to rollback policy. Please try again." };
  }
}

/**
 * Fetch version history for a given policy template, scoped to authorized users.
 */
export async function getPolicyVersions(templateId: string) {
  const session = await auth();
  if (!session?.user?.id) {
    throw new Error("Unauthorized");
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:read")) {
    throw new Error("Permission denied: You do not have permission to view policy versions.");
  }
  const userId = session.user.id;

  // Confirm user has access
  const template = await prisma.policyTemplate.findUnique({
    where: { id: templateId },
  });

  if (!template) {
    throw new Error("Policy not found");
  }

  const userToggle = await prisma.userPolicyToggle.findFirst({
    where: { userId, policyTemplateId: templateId },
  });

  if (!userToggle && !template.isDefault) {
    const userHasVersion = await prisma.policyVersion.findFirst({
      where: { userId, policyTemplateId: templateId },
    });
    if (!userHasVersion) {
      throw new Error("Unauthorized");
    }
  }

  const versions = await prisma.policyVersion.findMany({
    where: { policyTemplateId: templateId },
    orderBy: { versionNumber: "desc" },
    include: {
      editor: {
        select: {
          id: true,
          name: true,
          email: true,
          codename: true,
        },
      },
    },
  });

  return versions.map((v: any) => ({
    id: v.id,
    policyTemplateId: v.policyTemplateId,
    versionNumber: v.versionNumber,
    name: v.name,
    description: v.description,
    severity: v.severity,
    action: v.action,
    rules: v.rules,
    helpUrl: v.helpUrl ?? null,
    guidance: v.guidance ?? null,
    isActive: v.isActive ?? null,
    changeType: v.changeType ?? null,
    createdAt: v.createdAt.toISOString(),
    editor: v.editor,
  }));
}

async function applyUserPolicySeverityOverride(
  templateId: string,
  targetSeverity: StoredSeverity | null,
): Promise<PolicySeverityOverrideResult> {
  const session = await auth();
  if (!session?.user?.id) {
    return {
      ok: false,
      error: "Your session has expired. Sign in again to update policy severity.",
    };
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:edit")) {
    return {
      ok: false,
      error: "Permission denied: You do not have permission to modify policy severity.",
    };
  }
  const userId = session.user.id;

  const template = await prisma.policyTemplate.findUnique({
    where: { id: templateId },
    select: {
      id: true,
      name: true,
      description: true,
      severity: true,
      action: true,
      rules: true,
      isDefault: true,
      helpUrl: true,
      guidance: true,
    },
  });

  if (!template) {
    return { ok: false, error: "That policy no longer exists." };
  }

  const defaultSeverity = toStoredSeverity(template.severity);
  const nextOverride: StoredSeverity | null =
    targetSeverity === null || targetSeverity === defaultSeverity ? null : targetSeverity;
  const effectiveSeverity = resolveEffectivePolicySeverity(defaultSeverity, nextOverride);
  const isReset = nextOverride === null;

  try {
    await prisma.$transaction(async (tx: any) => {
      let existingToggle: { isActive?: boolean; severityOverride?: string | null } | null = null;
      if (typeof tx.userPolicyToggle?.findUnique === "function") {
        existingToggle = await tx.userPolicyToggle.findUnique({
          where: {
            userId_policyTemplateId: {
              userId,
              policyTemplateId: templateId,
            },
          },
          select: { isActive: true, severityOverride: true },
        });
      } else if (typeof tx.userPolicyToggle?.findFirst === "function") {
        existingToggle = await tx.userPolicyToggle.findFirst({
          where: { userId, policyTemplateId: templateId },
          select: { isActive: true, severityOverride: true },
        });
      }

      const previousSeverity = resolveEffectivePolicySeverity(
        defaultSeverity,
        existingToggle?.severityOverride,
      );

      await tx.userPolicyToggle.upsert({
        where: {
          userId_policyTemplateId: {
            userId,
            policyTemplateId: templateId,
          },
        },
        update: {
          severityOverride: nextOverride as any,
        },
        create: {
          userId,
          policyTemplateId: templateId,
          isActive: Boolean(existingToggle?.isActive ?? template.isDefault),
          severityOverride: nextOverride as any,
        },
      });

      if (tx.auditLog && typeof tx.auditLog.create === "function") {
        await tx.auditLog.create({
          data: sanitizeAuditLogInput({
            userId,
            action: isReset ? POLICY_SEVERITY_RESET_ACTION : POLICY_SEVERITY_OVERRIDE_ACTION,
            resource: `policy:${template.name}`,
            decision: isReset ? "RESET" : "OVERRIDDEN",
            metadata: {
              policyTemplateId: template.id,
              policyName: template.name,
              defaultSeverity,
              previousSeverity,
              newSeverity: effectiveSeverity,
              severityOverride: nextOverride,
            },
          }),
        });
      }

      if (tx.policyVersion && typeof tx.policyVersion.create === "function") {
        const latestVersion =
          typeof tx.policyVersion.findFirst === "function"
            ? await tx.policyVersion.findFirst({
                where: { policyTemplateId: templateId },
                orderBy: { versionNumber: "desc" },
                select: { versionNumber: true },
              })
            : null;
        const nextVersionNumber = (latestVersion?.versionNumber ?? 0) + 1;
        await tx.policyVersion.create({
          data: {
            policyTemplateId: templateId,
            userId,
            versionNumber: nextVersionNumber,
            name: template.name,
            description: template.description ?? "",
            severity: effectiveSeverity as any,
            action: template.action ?? "REVIEW REQUIRED",
            rules: template.rules ?? [],
            ...(template.helpUrl !== undefined ? { helpUrl: template.helpUrl } : {}),
            ...(template.guidance !== undefined ? { guidance: template.guidance } : {}),
            isActive: Boolean(existingToggle?.isActive ?? template.isDefault),
            changeType: isReset ? "SEVERITY_RESET" : "SEVERITY_OVERRIDE",
          },
        });
      }
    });
  } catch (err) {
    console.error("[Policies] Failed to update policy severity override:", (err as Error)?.message);
    return { ok: false, error: "Failed to update policy severity. Please try again." };
  }

  revalidatePath("/dashboard/policies");
  revalidatePath("/dashboard/audit");
  revalidatePath("/dashboard");
  await invalidatePolicyCache(userId);

  return {
    ok: true,
    effectiveSeverity,
    defaultSeverity,
    isOverridden: nextOverride !== null,
  };
}

/**
 * Set a per-user / organization effective severity override for a built-in or
 * custom policy without mutating the global PolicyTemplate default (#2603).
 */
export async function overridePolicySeverity(
  input: unknown,
): Promise<PolicySeverityOverrideResult> {
  const parsed = overridePolicySeveritySchema.safeParse(input);
  if (!parsed.success) {
    return {
      ok: false,
      error: parsed.error.issues[0]?.message || "Invalid severity override input.",
    };
  }

  return applyUserPolicySeverityOverride(
    parsed.data.templateId,
    toStoredSeverity(parsed.data.severity),
  );
}

/**
 * Reset a user's/organization's policy severity override back to the template
 * default and record the reset in Vault Logs (#2603).
 */
export async function resetPolicySeverity(input: unknown): Promise<PolicySeverityOverrideResult> {
  const parsed = resetPolicySeveritySchema.safeParse(input);
  if (!parsed.success) {
    return {
      ok: false,
      error: parsed.error.issues[0]?.message || "Invalid severity reset input.",
    };
  }

  return applyUserPolicySeverityOverride(parsed.data.templateId, null);
}

/**
 * Switch a policy between `ENFORCE` and `SHADOW` mode for the signed-in user/org
 * in a single action recorded in Vault Logs (#3201).
 */
export async function setPolicyEnforcementMode(input: unknown): Promise<PolicyEnforcementResult> {
  const session = await auth();
  if (!session?.user?.id) {
    return {
      ok: false,
      error: "Your session has expired. Sign in again to change enforcement mode.",
    };
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:toggle")) {
    return {
      ok: false,
      error: "Permission denied: You do not have permission to change policy enforcement mode.",
    };
  }
  const userId = session.user.id;

  const parsed = setPolicyEnforcementModeSchema.safeParse(input);
  if (!parsed.success) {
    return {
      ok: false,
      error: parsed.error.issues[0]?.message || "Invalid policy enforcement mode.",
    };
  }

  const { templateId, enforcementMode: nextMode } = parsed.data;

  const template = await prisma.policyTemplate.findUnique({
    where: { id: templateId },
    select: {
      id: true,
      name: true,
      description: true,
      severity: true,
      action: true,
      enforcementMode: true,
      rules: true,
      isDefault: true,
      helpUrl: true,
      guidance: true,
    },
  });

  if (!template) {
    return { ok: false, error: TOGGLE_ERRORS.notFound };
  }

  let previousMode: PolicyEnforcementMode = resolveEffectiveEnforcementMode(
    template.enforcementMode,
  );

  try {
    await prisma.$transaction(async (tx: any) => {
      let existingToggle: { isActive?: boolean; enforcementMode?: unknown } | null = null;
      if (typeof tx.userPolicyToggle?.findUnique === "function") {
        existingToggle = await tx.userPolicyToggle.findUnique({
          where: {
            userId_policyTemplateId: {
              userId,
              policyTemplateId: templateId,
            },
          },
          select: { isActive: true, enforcementMode: true },
        });
      } else if (typeof tx.userPolicyToggle?.findFirst === "function") {
        existingToggle = await tx.userPolicyToggle.findFirst({
          where: { userId, policyTemplateId: templateId },
          select: { isActive: true, enforcementMode: true },
        });
      }

      previousMode = resolveEffectiveEnforcementMode(
        template.enforcementMode,
        existingToggle?.enforcementMode,
      );

      await tx.userPolicyToggle.upsert({
        where: {
          userId_policyTemplateId: {
            userId,
            policyTemplateId: templateId,
          },
        },
        update: {
          enforcementMode: nextMode as any,
        },
        create: {
          userId,
          policyTemplateId: templateId,
          isActive: Boolean(existingToggle?.isActive ?? template.isDefault),
          enforcementMode: nextMode as any,
        },
      });

      if (tx.auditLog && typeof tx.auditLog.create === "function") {
        await tx.auditLog.create({
          data: sanitizeAuditLogInput({
            userId,
            action: POLICY_ENFORCEMENT_MODE_ACTION,
            resource: `policy:${template.name}`,
            decision: nextMode === "ENFORCE" ? "ENFORCED" : "SHADOW",
            metadata: {
              policyTemplateId: template.id,
              policyName: template.name,
              previousMode,
              newMode: nextMode,
              switchedToEnforce: previousMode === "SHADOW" && nextMode === "ENFORCE",
            },
          }),
        });
      }

      if (tx.policyVersion && typeof tx.policyVersion.create === "function") {
        const latestVersion =
          typeof tx.policyVersion.findFirst === "function"
            ? await tx.policyVersion.findFirst({
                where: { policyTemplateId: templateId },
                orderBy: { versionNumber: "desc" },
                select: { versionNumber: true },
              })
            : null;
        const nextVersionNumber = (latestVersion?.versionNumber ?? 0) + 1;
        await tx.policyVersion.create({
          data: {
            policyTemplateId: templateId,
            userId,
            versionNumber: nextVersionNumber,
            name: template.name,
            description: template.description ?? "",
            severity: template.severity as any,
            action: template.action ?? "REVIEW REQUIRED",
            enforcementMode: nextMode as any,
            rules: template.rules ?? [],
            ...(template.helpUrl !== undefined ? { helpUrl: template.helpUrl } : {}),
            ...(template.guidance !== undefined ? { guidance: template.guidance } : {}),
            isActive: Boolean(existingToggle?.isActive ?? template.isDefault),
            changeType: nextMode === "ENFORCE" ? "ENFORCE_MODE" : "SHADOW_MODE",
          },
        });
      }
    });
  } catch (err) {
    console.error("[Policies] Failed to update enforcement mode:", (err as Error)?.message);
    return { ok: false, error: "Failed to update policy enforcement mode. Please try again." };
  }

  revalidatePath("/dashboard/policies");
  revalidatePath("/dashboard/audit");
  revalidatePath("/dashboard");
  await invalidatePolicyCache(userId);

  return {
    ok: true,
    enforcementMode: nextMode,
    previousMode,
  };
}
