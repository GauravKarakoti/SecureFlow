import { describe, expect, it } from "vitest";
import { validateAndEnforceBulkQuorum } from "./filter-quorum-guard";
import { validateBulkTriageWithTenantQuorum } from "./triage";

describe("bulk-quorum-guard", () => {
  it("enforces tenant boundaries, batch limits, and deduplication via filter-quorum-guard", () => {
    const crossTenant = validateAndEnforceBulkQuorum({
      actorTenantId: "org-1",
      requesterId: "user-a",
      approverIds: ["user-b", "user-c"],
      reason: "Approved bulk cleanup for Q4",
      items: [
        { id: "f1", tenantId: "org-1" },
        { id: "f2", tenantId: "org-evil" },
      ],
    });
    expect(crossTenant.allowed).toBe(false);
    expect(crossTenant.code).toBe("TENANT_BOUNDARY_VIOLATION");

    const oversized = validateAndEnforceBulkQuorum({
      actorTenantId: "org-1",
      requesterId: "user-a",
      approverIds: ["user-b", "user-c"],
      reason: "Approved bulk cleanup for Q4",
      items: [
        { id: "f1", tenantId: "org-1" },
        { id: "f2", tenantId: "org-1" },
        { id: "f3", tenantId: "org-1" },
      ],
      maxBatchSize: 2,
    });
    expect(oversized.code).toBe("BATCH_LIMIT_EXCEEDED");
  });

  it("enforces self-approval blocking and quorum via triage.ts server action", async () => {
    const selfApp = await validateBulkTriageWithTenantQuorum({
      actorTenantId: "org-1",
      requesterId: "user-a",
      approverIds: ["user-a", "user-b"],
      reason: "Reviewed with SecOps",
      items: [{ id: "f1", tenantId: "org-1" }],
    });
    expect(selfApp.allowed).toBe(false);
    expect(selfApp.code).toBe("SELF_APPROVAL_BLOCKED");

    const ok = await validateBulkTriageWithTenantQuorum({
      actorTenantId: "org-1",
      requesterId: "user-a",
      approverIds: ["user-b", "user-c"],
      reason: "Reviewed with SecOps",
      items: [
        { id: "f1", tenantId: "org-1" },
        { id: "f1", tenantId: "org-1" },
      ],
    });
    expect(ok.allowed).toBe(true);
    expect(ok.dedupedCount).toBe(1);
  });
});
