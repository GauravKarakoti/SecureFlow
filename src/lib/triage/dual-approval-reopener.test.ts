import { describe, expect, it } from "vitest";
import { evaluateDualApprovalTransition } from "./approval-workflow";
import { reopenExpiredDismissals } from "./expiry";

describe("dual-approval-reopener", () => {
  it("enforces separation of duties and dual-approver quorum for CRITICAL/HIGH dismissals", () => {
    const selfApproved = evaluateDualApprovalTransition({
      findingId: "f1",
      severity: "CRITICAL",
      requesterId: "dev-alice",
      approverIds: ["dev-alice", "sec-bob"],
      targetStatus: "DISMISSED",
    });
    expect(selfApproved.approved).toBe(false);
    expect(selfApproved.reasonCode).toBe("SELF_APPROVAL_FORBIDDEN");

    const singleApprover = evaluateDualApprovalTransition({
      findingId: "f1",
      severity: "HIGH",
      requesterId: "dev-alice",
      approverIds: ["sec-bob"],
      targetStatus: "DISMISSED",
    });
    expect(singleApprover.approved).toBe(false);
    expect(singleApprover.reasonCode).toBe("INSUFFICIENT_APPROVALS");

    const dualApproved = evaluateDualApprovalTransition({
      findingId: "f1",
      severity: "CRITICAL",
      requesterId: "dev-alice",
      approverIds: ["sec-bob", "sec-carol"],
      targetStatus: "DISMISSED",
    });
    expect(dualApproved.approved).toBe(true);
    expect(dualApproved.reasonCode).toBe("APPROVED");
    expect(dualApproved.distinctValidApprovers).toEqual(["sec-bob", "sec-carol"]);
  });

  it("re-opens expired temporary dismissals while preserving active ones via expiry.ts", () => {
    const now = new Date("2026-12-25T12:00:00Z");
    const res = reopenExpiredDismissals(
      [
        { id: "f-expired", status: "DISMISSED", expiresAt: "2026-12-01T00:00:00Z" },
        { id: "f-active", status: "IGNORED", expiresAt: "2027-03-01T00:00:00Z" },
        { id: "f-perm", status: "FALSE_POSITIVE", expiresAt: null },
      ],
      now,
    );

    expect(res.reopened).toHaveLength(1);
    expect(res.reopened[0]).toMatchObject({
      previousStatus: "DISMISSED",
      newStatus: "OPEN",
    });
    expect(res.stillSuppressed.map((f) => f.id)).toEqual(["f-active", "f-perm"]);
  });
});
