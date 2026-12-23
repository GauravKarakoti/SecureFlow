import {
  FILTER_CACHE_TTL_MS,
  invalidateCachedActions,
} from "./audit-filter-cache";
import {
  hasOwnerRole,
  removesOwnerRole,
  type RoleName,
} from "./role-guard";

export type PrivilegeRejectionCode =
  | "LAST_OWNER_PROTECTED"
  | "SELF_ESCALATION_FORBIDDEN"
  | "SELF_OWNER_DEMOTION_FORBIDDEN";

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
 * Tenant-scoped audit-filter cache isolating cached action lists by `tenantId`
 * so mutating one tenant never flushes unrelated tenants' cached facets.
 */
export class TenantAuditFilterCache {
  private readonly store = new Map<string, { actions: string[]; expiresAt: number }>();
  private readonly ttlMs: number;
  private readonly clock: () => number;

  constructor(options: { ttlMs?: number; clock?: () => number } = {}) {
    this.ttlMs = Math.max(100, options.ttlMs ?? FILTER_CACHE_TTL_MS);
    this.clock = options.clock ?? Date.now;
  }

  read(tenantId: string): string[] | null {
    const entry = this.store.get(tenantId);
    if (!entry) return null;
    if (entry.expiresAt <= this.clock()) {
      this.store.delete(tenantId);
      return null;
    }
    return [...entry.actions];
  }

  write(tenantId: string, actions: readonly string[]): void {
    this.store.set(tenantId, {
      actions: [...actions],
      expiresAt: this.clock() + this.ttlMs,
    });
  }

  invalidateTenant(tenantId: string): string[] {
    const key = `audit-filter:${tenantId}`;
    const existed = this.store.delete(tenantId);
    return existed ? [key] : [];
  }

  size(): number {
    return this.store.size;
  }
}

export const defaultTenantAuditFilterCache = new TenantAuditFilterCache();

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
