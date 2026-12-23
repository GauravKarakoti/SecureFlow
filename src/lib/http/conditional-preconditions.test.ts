import { describe, expect, it } from "vitest";
import {
  evaluateIfMatchPrecondition,
  normalizeVaryHeader,
} from "./conditional-preconditions";
import {
  checkIfMatchPrecondition,
  conditionalJsonResponse,
  generateWeakEtag,
} from "./etag";

describe("conditional-preconditions", () => {
  it("evaluates strong If-Match preconditions and rejects weak or mismatched tags with 412", () => {
    expect(
      checkIfMatchPrecondition({
        ifMatchHeader: '"abc123"',
        currentStrongEtag: '"abc123"',
      }),
    ).toEqual({ satisfied: true, statusCode: 200, reason: "MATCHED" });

    expect(
      checkIfMatchPrecondition({
        ifMatchHeader: 'W/"abc123"',
        currentStrongEtag: '"abc123"',
      }),
    ).toEqual({ satisfied: false, statusCode: 412, reason: "WEAK_ETAG_REJECTED" });

    expect(
      evaluateIfMatchPrecondition({
        ifMatchHeader: '"stale"',
        currentStrongEtag: '"fresh"',
      }),
    ).toEqual({ satisfied: false, statusCode: 412, reason: "ETAG_MISMATCH" });

    expect(
      evaluateIfMatchPrecondition({
        ifMatchHeader: null,
        currentStrongEtag: '"fresh"',
        requireHeader: true,
      }),
    ).toEqual({ satisfied: false, statusCode: 428, reason: "MISSING_IF_MATCH" });
  });

  it("normalizes Vary headers case-insensitively and attaches Vary on conditionalJsonResponse", () => {
    expect(
      normalizeVaryHeader("accept-encoding, Accept-Language, authorization"),
    ).toBe("accept-encoding, Accept-Language, authorization, Cookie");

    const payload = { count: 3 };
    const etag = generateWeakEtag(payload);
    const req = new Request("https://secureflow.example.com/api/findings", {
      headers: { "if-none-match": etag },
    });

    const res304 = conditionalJsonResponse(req, payload);
    expect(res304.status).toBe(304);
    expect(res304.headers.get("Vary")).toContain("Authorization");
    expect(res304.headers.get("Vary")).toContain("Cookie");
  });
});
