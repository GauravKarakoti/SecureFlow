import { describe, expect, it } from "vitest";
import { partitionWithScopedLegalHolds } from "./legal-hold";
import { buildSignedPurgePlanWithReceipt, verifySignedPurgeReceipt } from "./purge-receipt";

describe("hold-purge-guard", () => {
  const now = new Date("2026-12-25T00:00:00Z");
  const cutoff = new Date("2025-06-01T00:00:00Z");
  const secret = "retention-hmac-signing-secret-3172";

  it("enforces active TENANT/REPO/RECORD holds over TTL purge eligibility and ignores expired holds", () => {
    const records = [
      { id: "r1", tenantId: "t-held", repositoryId: "repo-1", createdAt: "2024-01-01T00:00:00Z" },
      {
        id: "r2",
        tenantId: "t-free",
        repositoryId: "repo-held",
        createdAt: "2024-01-01T00:00:00Z",
      },
      {
        id: "r3",
        tenantId: "t-free",
        repositoryId: "repo-free",
        createdAt: "2024-01-01T00:00:00Z",
      },
    ];

    const res = partitionWithScopedLegalHolds(
      records,
      cutoff,
      [
        { holdId: "h1", scope: "TENANT", targetId: "t-held", expiresAtMs: null },
        { holdId: "h2", scope: "REPO", targetId: "repo-held", expiresAtMs: now.getTime() + 60_000 },
        { holdId: "h3", scope: "RECORD", targetId: "r3", expiresAtMs: now.getTime() - 1000 }, // expired!
      ],
      { now },
    );

    expect(res.eligibleForPurge.map((r) => r.id)).toEqual(["r3"]);
    expect(res.retainedWithReason.map((r) => r.record.id).sort()).toEqual(["r1", "r2"]);
  });

  it("signs and constant-time verifies purge receipts via purge-receipt", () => {
    const plan = buildSignedPurgePlanWithReceipt(
      [
        { id: "r1", repositoryId: "repo-1", createdAt: "2024-01-01T00:00:00Z", legalHold: true },
        { id: "r2", repositoryId: "repo-2", createdAt: "2024-01-01T00:00:00Z" },
      ],
      cutoff,
      secret,
      { now },
    );

    expect(plan.receipt.purgedRecordIds).toEqual(["r2"]);
    expect(verifySignedPurgeReceipt(plan.receipt, plan.signature, secret)).toBe(true);
    expect(
      verifySignedPurgeReceipt(
        { ...plan.receipt, purgedRecordIds: ["r2", "r1"] },
        plan.signature,
        secret,
      ),
    ).toBe(false);
  });
});
