import { describe, expect, it } from "vitest";
import {
  bulkTriageReducer,
  createInitialBulkTriageState,
  validateBulkTriageTransition,
} from "./bulk-triage-state";

describe("bulk-triage-state (#2787)", () => {
  it("validates justification requirements for CRITICAL/HIGH suppressions", () => {
    const blocked = validateBulkTriageTransition({
      targetStatus: "FALSE_POSITIVE",
      selectedFindings: [{ id: "f1", severity: "CRITICAL", status: "OPEN" }],
      reason: "no",
    });
    expect(blocked.valid).toBe(false);
    expect(blocked.error).toContain("at least 8 characters");

    const allowed = validateBulkTriageTransition({
      targetStatus: "FALSE_POSITIVE",
      selectedFindings: [{ id: "f1", severity: "CRITICAL", status: "OPEN" }],
      reason: "Sanitized via parameterized query in caller",
    });
    expect(allowed.valid).toBe(true);
    expect(allowed.error).toBeNull();
  });

  it("supports range selection and optimistic rollback on failure", () => {
    const ordered = ["f1", "f2", "f3", "f4"];
    let state = createInitialBulkTriageState({
      f1: "OPEN",
      f2: "OPEN",
      f3: "OPEN",
      f4: "OPEN",
    });

    state = bulkTriageReducer(state, { type: "TOGGLE_SELECT", id: "f1" });
    state = bulkTriageReducer(state, {
      type: "RANGE_SELECT",
      targetId: "f3",
      orderedIds: ordered,
    });
    expect(state.selectedIds).toEqual(["f1", "f2", "f3"]);

    state = bulkTriageReducer(state, {
      type: "BEGIN_OPTIMISTIC_UPDATE",
      targetStatus: "RESOLVED",
    });
    expect(state.isSubmitting).toBe(true);
    expect(state.statusesById.f2).toBe("RESOLVED");

    state = bulkTriageReducer(state, {
      type: "ROLLBACK_UPDATE",
      errorMessage: "Server error 500",
    });
    expect(state.isSubmitting).toBe(false);
    expect(state.statusesById.f2).toBe("OPEN");
    expect(state.validationError).toBe("Server error 500");
  });
});
