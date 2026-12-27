/** How long a filter list stays servable. */
export const FILTER_CACHE_TTL_MS = 60_000;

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
