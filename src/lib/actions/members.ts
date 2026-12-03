"use server";

import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { revalidatePath } from "next/cache";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { assertCan, can, getUserRole, type InstallationRole } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import {
  ADMIN_ROLE,
  OWNER_ROLE,
  DEMOTE_LAST_ADMIN_MESSAGE,
  DEMOTE_LAST_OWNER_MESSAGE,
  assertAdminsRemain,
  hasOwnerRole,
  isNoOpRoleChange,
  isSelfDemotion,
  isSelfOwnerDemotion,
  isUniqueConstraintError,
  removesAdminRole,
  removesOwnerRole,
  type RoleName,
} from "@/lib/admin/role-guard";
import { invalidateCachedActions } from "@/lib/admin/audit-filter-cache";

const ADMIN_COUNT_WHERE = {
  roles: { some: { role: { name: ADMIN_ROLE } } },
};

export interface InstallationMemberRow {
  id: string;
  name: string | null;
  email: string | null;
  codename: string | null;
  image: string | null;
  role: InstallationRole;
  roles: string[];
  repoCount: number;
  createdAt: Date;
}

/**
 * Resolves or creates a Role row by name.
 */
async function resolveRole(tx: any, name: string) {
  try {
    return await tx.role.upsert({
      where: { name },
      update: {},
      create: { name, description: `${name} access` },
    });
  } catch (err) {
    if (!isUniqueConstraintError(err)) throw err;
    const existing = await tx.role.findUnique({ where: { name } });
    if (!existing) throw err;
    return existing;
  }
}

/**
 * Fetches all members of the installation/organization with their assigned role.
 */
export async function getInstallationMembers(): Promise<InstallationMemberRow[]> {
  const session = await auth();
  if (!session?.user?.id) {
    throw new Error("Unauthorized");
  }

  const effectiveActor = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveActor, null, "members:read");

  const users = await prisma.user.findMany({
    orderBy: { createdAt: "desc" },
    include: {
      roles: {
        include: { role: true },
      },
      organizationMembership: {
        select: { role: true },
      },
      repositories: {
        select: { id: true },
      },
    },
  });

  return users.map((u: any) => {
    const roles = (u.roles || []).map((r: any) => r.role.name);
    const organizationRole = u.organizationMembership?.role ?? null;
    const role = getUserRole({ id: u.id, organizationRole, roles });

    return {
      id: u.id,
      name: u.name,
      email: u.email,
      codename: u.codename,
      image: u.image,
      role,
      roles,
      repoCount: (u.repositories || []).length,
      createdAt: u.createdAt,
    };
  });
}

function toOrgMemberRole(role: RoleName): "OWNER" | "ADMIN" | "VIEWER" {
  if (role === "VIEWER") return "VIEWER";
  if (role === "ADMIN" || role === "TRIAGER") return "ADMIN";
  return "OWNER";
}

/**
 * Updates an organization member's role (OWNER, ADMIN, VIEWER).
 *
 * Rules:
 * - Only OWNERs can change member roles.
 * - Cannot remove own OWNER/ADMIN role (self-demotion blocked).
 * - Cannot demote the last remaining OWNER (or legacy last ADMIN).
 * - Every change is recorded in AuditLog (Vault Logs).
 */
export async function updateMemberRole(targetUserId: string, newRole: RoleName) {
  const session = await auth();
  if (!session?.user?.id) {
    throw new Error("Unauthorized: Sign in required");
  }

  // Only organization owners can make role changes
  const effectiveActor = await resolveUserWithOrgRole(session.user);
  assertCan(effectiveActor, null, "members:manage");
  const actorId = session.user.id;
  const actorRole = getUserRole(effectiveActor);

  if (
    (actorRole === OWNER_ROLE && isSelfOwnerDemotion(actorId, targetUserId, newRole)) ||
    (actorRole === ADMIN_ROLE && isSelfDemotion(actorId, targetUserId, newRole))
  ) {
    throw new Error("You cannot remove your own owner role.");
  }

  const target = await prisma.user.findUnique({
    where: { id: targetUserId },
    include: {
      roles: { include: { role: true } },
      organizationMembership: { select: { role: true } },
    },
  });

  if (!target) {
    throw new Error("User not found.");
  }

  const oldRoles: string[] = (target.roles || []).map((r: any) => r.role.name);
  const oldOrgRole: string | null = target.organizationMembership?.role ?? null;
  const effectiveOldRole = getUserRole({
    id: target.id,
    organizationRole: oldOrgRole,
    roles: oldRoles,
  });

  if (
    (oldOrgRole && oldOrgRole === newRole && isNoOpRoleChange(oldRoles, newRole)) ||
    (!oldOrgRole && isNoOpRoleChange(oldRoles, newRole))
  ) {
    return { success: true, unchanged: true };
  }

  const targetOrgCountFn = (prisma as any)?.organizationMember?.count;
  const hasOrgMemberModel = typeof targetOrgCountFn === "function";

  // Fast pre-check before transaction
  if (hasOrgMemberModel && removesOwnerRole(oldOrgRole ? [oldOrgRole] : oldRoles, newRole)) {
    const ownerCount = await targetOrgCountFn({ where: { role: OWNER_ROLE } });
    assertAdminsRemain(ownerCount - 1, DEMOTE_LAST_OWNER_MESSAGE);
  } else if (removesAdminRole(oldRoles, newRole)) {
    const adminCount = await prisma.user.count({ where: ADMIN_COUNT_WHERE });
    assertAdminsRemain(adminCount - 1, DEMOTE_LAST_ADMIN_MESSAGE);
  }

  await prisma.$transaction(async (tx: any) => {
    const roleRecord = await resolveRole(tx, newRole);

    await tx.userRole.deleteMany({ where: { userId: targetUserId } });
    await tx.userRole.create({
      data: { userId: targetUserId, roleId: roleRecord.id },
    });

    if (tx.organizationMember && typeof tx.organizationMember.upsert === "function") {
      const targetOrgRole = toOrgMemberRole(newRole);
      await tx.organizationMember.upsert({
        where: { userId: targetUserId },
        create: {
          userId: targetUserId,
          role: targetOrgRole,
        },
        update: {
          role: targetOrgRole,
        },
      });
    }

    // Post-check invariant inside transaction
    if (
      tx.organizationMember &&
      typeof tx.organizationMember.count === "function" &&
      removesOwnerRole(oldOrgRole ? [oldOrgRole] : oldRoles, newRole)
    ) {
      const remainingOwners = await tx.organizationMember.count({ where: { role: OWNER_ROLE } });
      assertAdminsRemain(remainingOwners, DEMOTE_LAST_OWNER_MESSAGE);
    } else if (removesAdminRole(oldRoles, newRole)) {
      const remainingAdmins = await tx.user.count({ where: ADMIN_COUNT_WHERE });
      assertAdminsRemain(remainingAdmins, DEMOTE_LAST_ADMIN_MESSAGE);
    }

    // Audit log entry for role change (written to Vault Logs)
    await tx.auditLog.create({
      data: sanitizeAuditLogInput({
        userId: actorId,
        action: "MEMBER_ROLE_UPDATE",
        resource: `user:${targetUserId}`,
        decision: newRole,
        metadata: {
          targetUserId,
          targetEmail: target.email,
          targetCodename: target.codename,
          oldRole: effectiveOldRole,
          oldRoles,
          newRole,
        },
      }),
    });
  });

  invalidateCachedActions();

  revalidatePath("/dashboard/members");
  revalidatePath("/dashboard/audit");
  revalidatePath("/admin/users");
  revalidatePath("/admin");

  return { success: true };
}
