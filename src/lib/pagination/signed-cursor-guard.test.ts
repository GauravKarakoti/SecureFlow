import { describe, expect, it } from "vitest";
import {
  clampStrictPaginationLimit,
  encodeScopeBoundPaginationCursor,
  verifyScopeBoundPaginationCursor,
} from "./cursor";
import { decodeSignedFilterCursor, encodeSignedFilterCursor } from "../findings/cursor-filter";

describe("signed-cursor-guard", () => {
  const secret = "cursor-hmac-signing-secret-3236";

  it("clamps pagination limits safely across NaN, negative, zero, and oversized inputs", () => {
    expect(clampStrictPaginationLimit(undefined)).toBe(20);
    expect(clampStrictPaginationLimit("abc")).toBe(20);
    expect(clampStrictPaginationLimit(-5)).toBe(1);
    expect(clampStrictPaginationLimit(0)).toBe(1);
    expect(clampStrictPaginationLimit(99999)).toBe(100);
    expect(clampStrictPaginationLimit("42")).toBe(42);
  });

  it("enforces HMAC integrity, scope binding, and TTL on pagination cursors", () => {
    const t0 = 1_700_000_000_000;
    const token = encodeScopeBoundPaginationCursor(
      { id: "row-10", createdAt: "2026-12-27T00:00:00Z" },
      secret,
      { scope: "tenant:org-1:findings", ttlMs: 10_000, nowMs: t0 },
    );

    expect(
      verifyScopeBoundPaginationCursor(token, secret, {
        expectedScope: "tenant:org-1:findings",
        nowMs: t0 + 5_000,
      }).valid,
    ).toBe(true);

    expect(
      verifyScopeBoundPaginationCursor(token, secret, {
        expectedScope: "tenant:org-2:findings",
        nowMs: t0 + 5_000,
      }).code,
    ).toBe("SCOPE_MISMATCH");

    expect(
      verifyScopeBoundPaginationCursor(`${token}x`, secret, {
        expectedScope: "tenant:org-1:findings",
        nowMs: t0 + 5_000,
      }).code,
    ).toBe("TAMPERED_SIGNATURE");

    expect(
      verifyScopeBoundPaginationCursor(token, secret, {
        expectedScope: "tenant:org-1:findings",
        nowMs: t0 + 20_000,
      }).code,
    ).toBe("CURSOR_EXPIRED");
  });

  it("wires HMAC-signed filter-bound cursors into findings/cursor-filter", () => {
    const token = encodeSignedFilterCursor(
      { id: "f-10", sortKey: "CRITICAL", dir: "next", filterHash: "hash-abc" },
      secret,
    );
    const ok = decodeSignedFilterCursor(token, secret, "hash-abc");
    expect(ok.valid).toBe(true);
    expect(ok.payload?.id).toBe("f-10");

    const wrongFilter = decodeSignedFilterCursor(token, secret, "hash-other");
    expect(wrongFilter.valid).toBe(false);
    expect(wrongFilter.code).toBe("SCOPE_MISMATCH");
  });
});
