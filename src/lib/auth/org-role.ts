import prisma from "@/lib/prisma";
import { getUserRole, type InstallationRole, type UserRoleLike } from "@/lib/auth/permissions";

/**
 * Resolves the authoritative role for an authenticated session user by checking
 * their persisted OrganizationMember row when available, falling back cleanly
 * to session claims (and preserving partial Prisma test mocks).
 */
export async function resolveUserWithOrgRole(
  user: UserRoleLike | null | undefined,
): Promise<UserRoleLike | null | undefined> {
  if (!user) return user;

  if (user.id) {
    try {
      const findUnique = (prisma as any)?.organizationMember?.findUnique;
      if (typeof findUnique === "function") {
        const member = await findUnique({
          where: { userId: user.id },
          select: { role: true },
        });
        if (member?.role) {
          return {
            ...user,
            organizationRole: member.role,
          };
        }
      }
    } catch {
      // Ignore lookup failures in unit tests or pre-migration environments and
      // rely on existing session role claims.
    }
  }

  return user;
}

/**
 * Convenience helper returning the resolved canonical role for a user.
 */
export async function resolveEffectiveRole(
  user: UserRoleLike | null | undefined,
): Promise<InstallationRole> {
  const effectiveUser = await resolveUserWithOrgRole(user);
  return getUserRole(effectiveUser);
}
