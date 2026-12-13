import { describe, expect, it } from "vitest";
import {
  buildCursorPaginationPlan,
  clampCursorLimit,
  computeFilterSignature,
  decodeFilterBoundCursor,
  encodeFilterBoundCursor,
  normalizeFindingsQuery,
  planFindingsCursorPagination,
} from "./query";

describe("findings cursor-filter (#2695)", () => {
  it("produces identical filter signatures regardless of array filter order", () => {
    const q1 = normalizeFindingsQuery({
      severity: ["HIGH", "CRITICAL"],
      status: ["OPEN", "IN_REVIEW"],
      sort: "newest",
    });
    const q2 = normalizeFindingsQuery({
      severity: ["CRITICAL", "HIGH"],
      status: ["IN_REVIEW", "OPEN"],
      sort: "newest",
    });

    expect(computeFilterSignature(q1)).toBe(computeFilterSignature(q2));
  });

  it("encodes and decodes filter-bound base64url cursors and rejects mismatched filters", () => {
    const q1 = normalizeFindingsQuery({ severity: ["HIGH"] });
    const q2 = normalizeFindingsQuery({ severity: ["LOW"] });

    const h1 = computeFilterSignature(q1);
    const h2 = computeFilterSignature(q2);

    const token = encodeFilterBoundCursor({
      id: "finding-42",
      sortKey: "2026-12-01T00:00:00.000Z",
      dir: "next",
      filterHash: h1,
    });

    const ok = decodeFilterBoundCursor(token, h1);
    expect(ok.valid).toBe(true);
    if (ok.valid) {
      expect(ok.payload.id).toBe("finding-42");
      expect(ok.payload.dir).toBe("next");
    }

    const mismatch = decodeFilterBoundCursor(token, h2);
    expect(mismatch).toEqual({ valid: false, reason: "filter_mismatch" });

    expect(decodeFilterBoundCursor("not-valid-base64-json", h1)).toEqual({
      valid: false,
      reason: "malformed",
    });
  });

  it("builds a CursorPaginationPlan and clamps limit safely", () => {
    expect(clampCursorLimit(500)).toBe(100);
    expect(clampCursorLimit(-5)).toBe(1);
    expect(clampCursorLimit(undefined, 25)).toBe(25);

    const base = normalizeFindingsQuery({ severity: ["CRITICAL"], pageSize: 20 });
    const hash = computeFilterSignature(base);
    const cursor = encodeFilterBoundCursor({
      id: "f-99",
      sortKey: "99",
      dir: "next",
      filterHash: hash,
    });

    const validPlan = buildCursorPaginationPlan({ ...base, cursor, limit: 50 });
    expect(validPlan.cursorStatus).toBe("valid");
    expect(validPlan.limit).toBe(50);
    expect(validPlan.cursor?.id).toBe("f-99");

    const stalePlan = buildCursorPaginationPlan({
      ...normalizeFindingsQuery({ severity: ["LOW"] }),
      cursor,
    });
    expect(stalePlan.cursorStatus).toBe("filter_mismatch");
    expect(stalePlan.cursor).toBeNull();
    expect(stalePlan.query.cursor).toBeNull();

    const endToEnd = planFindingsCursorPagination({
      severity: ["CRITICAL"],
      cursor,
      limit: 250,
    });
    expect(endToEnd.cursorStatus).toBe("valid");
    expect(endToEnd.limit).toBe(100);
  });
});
