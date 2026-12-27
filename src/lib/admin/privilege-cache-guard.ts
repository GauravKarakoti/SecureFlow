import { invalidateCachedActions } from "./audit-filter-cache";
import { TenantAuditFilterCache, defaultTenantAuditFilterCache } from "./tenant-audit-filter-cache";

export { TenantAuditFilterCache, defaultTenantAuditFilterCache };

export const OWNER_ROLE = "OWNER";

export type OrganizationRoleName = "OWNER" | "ADMIN" | "VIEWER";
export type RoleName = "OWNER" | "ADMIN" | "USER" | "TRIAGER" | "VIEWER";

/** Whether `roles` includes the organization owner role. */
export function hasOwnerRole(roles: readonly string[]): boolean {
  return roles.includes(OWNER_ROLE);
}

/** Whether replacing `oldRoles` with `newRole` removes the owner role. */
export function removesOwnerRole(oldRoles: readonly string[], newRole: RoleName): boolean {
  return newRole !== OWNER_ROLE && hasOwnerRole(oldRoles);
}

export type PrivilegeRejectionCode =
  "LAST_OWNER_PROTECTED" | "SELF_ESCALATION_FORBIDDEN" | "SELF_OWNER_DEMOTION_FORBIDDEN";

export interface PrivilegeMutationInput {
  tenantId: string;
  actorId: string;
  actorRoles: readonly string[];
  targetId: string;
  targetOldRoles: readonly string[];
  nextRole: RoleName;
  remainingOwnersAfterMutation: number;
  auditCorrelationId?: string;
  tenantCache?: TenantAuditFilterCache;
}

export interface PrivilegeMutationGuardResult {
  allowed: boolean;
  rejectionCode: PrivilegeRejectionCode | null;
  invalidatedKeys: string[];
  auditCorrelationId: string | null;
  reason: string;
}

const ROLE_HIERARCHY_RANK: Record<string, number> = {
  VIEWER: 1,
  USER: 2,
  TRIAGER: 3,
  ADMIN: 4,
  OWNER: 5,
};

function highestRoleRank(roles: readonly string[]): number {
  let max = 0;
  for (const r of roles) {
    const rank = ROLE_HIERARCHY_RANK[r.trim().toUpperCase()] ?? 0;
    if (rank > max) max = rank;
  }
  return max;
}

/**
 * Evaluates privilege-mutation invariants (last-owner protection, self-escalation
 * blocking) and selectively invalidates tenant audit-filter caches on approval.
 */
export function evaluatePrivilegeMutationGuard(
  input: PrivilegeMutationInput,
): PrivilegeMutationGuardResult {
  const correlationId = input.auditCorrelationId ?? null;

  if (
    removesOwnerRole(input.targetOldRoles, input.nextRole) &&
    input.remainingOwnersAfterMutation < 1
  ) {
    return {
      allowed: false,
      rejectionCode: "LAST_OWNER_PROTECTED",
      invalidatedKeys: [],
      auditCorrelationId: correlationId,
      reason: "Cannot demote or remove the last remaining organization owner",
    };
  }

  if (input.actorId === input.targetId) {
    const currentRank = highestRoleRank(input.actorRoles);
    const nextRank = ROLE_HIERARCHY_RANK[input.nextRole] ?? 0;

    if (nextRank > currentRank) {
      return {
        allowed: false,
        rejectionCode: "SELF_ESCALATION_FORBIDDEN",
        invalidatedKeys: [],
        auditCorrelationId: correlationId,
        reason: `Actor '${input.actorId}' cannot self-escalate to role '${input.nextRole}'`,
      };
    }

    if (hasOwnerRole(input.actorRoles) && input.nextRole !== "OWNER") {
      return {
        allowed: false,
        rejectionCode: "SELF_OWNER_DEMOTION_FORBIDDEN",
        invalidatedKeys: [],
        auditCorrelationId: correlationId,
        reason: "Organization owners cannot demote themselves directly",
      };
    }
  }

  const cache = input.tenantCache ?? defaultTenantAuditFilterCache;
  const invalidatedKeys = cache.invalidateTenant(input.tenantId);
  invalidateCachedActions();

  return {
    allowed: true,
    rejectionCode: null,
    invalidatedKeys,
    auditCorrelationId: correlationId,
    reason: `Privilege change approved for '${input.targetId}' -> '${input.nextRole}'`,
  };
}
