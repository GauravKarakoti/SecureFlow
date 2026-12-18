import { describe, expect, it } from "vitest";
import { buildStagedPurgePlanWithReceipt, verifyPurgeReceipt } from "./purge-receipt";
import { filterPurgeCandidatesWithLegalHold } from "./purge";

describe("purge-receipt", () => {
  const cutoff = new Date("2026-10-01T00:00:00Z");

  it("guarantees zero legal-hold records are purged and emits a verifiable SHA-256 receipt", () => {
    const candidates = [
      { id: "rec-old-1", createdAt: new Date("2025-01-01T00:00:00Z"), legalHold: false },
      { id: "rec-held", createdAt: new Date("2025-01-01T00:00:00Z"), legalHold: true },
      { id: "rec-incident", createdAt: new Date("2025-01-01T00:00:00Z"), openIncident: true },
      { id: "rec-grace", createdAt: new Date("2026-11-01T00:00:00Z"), legalHold: false },
    ];

    const plan = buildStagedPurgePlanWithReceipt(
      candidates,
      cutoff,
      { enforcedFrameworks: ["SOC2"], now: new Date("2026-12-18T00:00:00Z") },
      { generatedAt: new Date("2026-12-18T00:00:00Z") },
    );

    expect(plan.eligibleForPurge.map((r) => r.id)).toEqual(["rec-old-1"]);
    expect(plan.heldByLegalHold.map((r) => r.record.id)).toEqual(["rec-held"]);
    expect(plan.otherRetained.map((r) => r.record.id)).toEqual(["rec-incident"]);
    expect(plan.receipt.purgedCount).toBe(1);
    expect(plan.receipt.heldByLegalHoldCount).toBe(1);
    expect(verifyPurgeReceipt(plan.receipt)).toBe(true);
  });

  it("detects receipt tampering and produces deterministic hashes across input order", () => {
    const a = { id: "rec-a", createdAt: new Date("2025-01-01T00:00:00Z") };
    const b = { id: "rec-b", createdAt: new Date("2025-02-01T00:00:00Z") };
    const gen = new Date("2026-12-18T00:00:00Z");

    const p1 = buildStagedPurgePlanWithReceipt([a, b], cutoff, {}, { generatedAt: gen });
    const p2 = buildStagedPurgePlanWithReceipt([b, a], cutoff, {}, { generatedAt: gen });
    expect(p1.receipt.receiptHash).toBe(p2.receipt.receiptHash);

    const tampered = { ...p1.receipt, purgedRecordIds: ["rec-a", "rec-c"] };
    expect(verifyPurgeReceipt(tampered)).toBe(false);
  });

  it("wires staged purge receipt generation into filterPurgeCandidatesWithLegalHold", () => {
    const res = filterPurgeCandidatesWithLegalHold(
      [{ id: "rec-1", createdAt: new Date("2025-01-01T00:00:00Z") }],
      cutoff,
    );
    expect(res.receipt.purgedRecordIds).toEqual(["rec-1"]);
    expect(verifyPurgeReceipt(res.receipt)).toBe(true);
  });
});
