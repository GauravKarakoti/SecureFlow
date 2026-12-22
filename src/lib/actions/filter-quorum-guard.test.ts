import { describe, expect, it } from "vitest";
import {
  evaluateTriageApprovalQuorum,
  normalizeBoundedSavedViewFilters,
} from "./filter-quorum-guard";
import { sanitizeViewFilters } from "./saved-views";
import { checkBulkTriageQuorum } from "./triage";

describe("filter-quorum-guard", () => {
  it("sanitizes saved-view filters to valid enums and bounded array lengths", async () => {
    const cleaned = normalizeBoundedSavedViewFilters(
      {
        severity: ["critical", "INVALID_SEV", "high", "critical"],
        confidence: ["high", "BOGUS"],
        sort: "malicious_sql",
        unknownField: "drop table",
        search: "  sqli  ",
      },
      { maxArrayItems: 5 },
    );

    expect(cleaned).toEqual({
      severity: ["CRITICAL", "HIGH"],
      confidence: ["HIGH"],
      search: "sqli",
    });

    const viaAction = await sanitizeViewFilters({
      severity: ["HIGH", "NOT_REAL"],
      sort: "severity_desc",
    });
    expect(viaAction).toEqual({ severity: ["HIGH"], sort: "severity_desc" });
  });

  it("rejects self-approval and under-privileged approvers on CRITICAL/HIGH dismissals", async () => {
    const selfAttempt = await checkBulkTriageQuorum({
      requesterId: "user-1",
      approverId: "user-1",
      approverRole: "OWNER",
      severity: "CRITICAL",
      status: "DISMISSED",
    });
    expect(selfAttempt).toEqual({
      approved: false,
      requiresQuorum: true,
      rejectionCode: "SELF_APPROVAL_FORBIDDEN",
    });

    const viewerAttempt = evaluateTriageApprovalQuorum({
      requesterId: "user-1",
      approverId: "user-2",
      approverRole: "VIEWER",
      severity: "HIGH",
      status: "FALSE_POSITIVE",
    });
    expect(viewerAttempt).toEqual({
      approved: false,
      requiresQuorum: true,
      rejectionCode: "INSUFFICIENT_APPROVER_ROLE",
    });

    const validQuorum = await checkBulkTriageQuorum({
      requesterId: "user-1",
      approverId: "user-2",
      approverRole: "TRIAGER",
      severity: "CRITICAL",
      status: "DISMISSED",
    });
    expect(validQuorum).toEqual({
      approved: true,
      requiresQuorum: true,
      rejectionCode: null,
    });
  });
});
