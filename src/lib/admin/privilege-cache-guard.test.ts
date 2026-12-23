import { describe, expect, it } from "vitest";
import {
  TenantAuditFilterCache,
} from "./privilege-cache-guard";
import { guardTenantPrivilegeMutation } from "./role-guard";
import { invalidateTenantCachedActions } from "./audit-filter-cache";

describe("privilege-cache-guard", () => {
  it("protects last owner and blocks self-escalation without invalidating caches", () => {
    const cache = new TenantAuditFilterCache();
    cache.write("tenant-1", ["ROLE_UPDATED"]);
    cache.write("tenant-2", ["SCAN_TRIGGERED"]);

    const lastOwner = guardTenantPrivilegeMutation({
      tenantId: "tenant-1",
      actorId: "owner-1",
      actorRoles: ["OWNER"],
      targetId: "owner-2",
      targetOldRoles: ["OWNER"],
      nextRole: "ADMIN",
      remainingOwnersAfterMutation: 0,
      auditCorrelationId: "corr-1",
      tenantCache: cache,
    });
    expect(lastOwner.allowed).toBe(false);
    expect(lastOwner.rejectionCode).toBe("LAST_OWNER_PROTECTED");
    expect(cache.read("tenant-1")).toEqual(["ROLE_UPDATED"]);

    const selfEsc = guardTenantPrivilegeMutation({
      tenantId: "tenant-1",
      actorId: "user-1",
      actorRoles: ["TRIAGER"],
      targetId: "user-1",
      targetOldRoles: ["TRIAGER"],
      nextRole: "OWNER",
      remainingOwnersAfterMutation: 2,
      tenantCache: cache,
    });
    expect(selfEsc.allowed).toBe(false);
    expect(selfEsc.rejectionCode).toBe("SELF_ESCALATION_FORBIDDEN");
  });

  it("selectively invalidates only the mutated tenant cache on approved privilege change", () => {
    const cache = new TenantAuditFilterCache();
    cache.write("tenant-1", ["ROLE_UPDATED"]);
    cache.write("tenant-2", ["SCAN_TRIGGERED"]);

    const approved = guardTenantPrivilegeMutation({
      tenantId: "tenant-1",
      actorId: "owner-1",
      actorRoles: ["OWNER"],
      targetId: "user-2",
      targetOldRoles: ["VIEWER"],
      nextRole: "ADMIN",
      remainingOwnersAfterMutation: 1,
      auditCorrelationId: "corr-42",
      tenantCache: cache,
    });

    expect(approved.allowed).toBe(true);
    expect(approved.invalidatedKeys).toEqual(["audit-filter:tenant-1"]);
    expect(approved.auditCorrelationId).toBe("corr-42");
    expect(cache.read("tenant-1")).toBeNull();
    expect(cache.read("tenant-2")).toEqual(["SCAN_TRIGGERED"]);

    expect(invalidateTenantCachedActions("tenant-2", cache)).toEqual([
      "audit-filter:tenant-2",
    ]);
    expect(cache.read("tenant-2")).toBeNull();
  });
});
