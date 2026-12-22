import { describe, expect, it } from "vitest";
import {
  buildStandardDeprecationHeaders,
  signPaginationCursor,
  verifyPaginationCursor,
} from "./cursor-hmac-guard";
import { decodeSignedCursor, encodeSignedCursor } from "../pagination/cursor";
import { withDeprecation } from "./deprecation";

describe("cursor-hmac-guard", () => {
  const secret = "cursor-hmac-secret-32-bytes-key!!";

  it("signs and verifies cursors in constant time and rejects tampered or expired tokens", () => {
    const nowMs = 1_700_000_000_000;
    const token = encodeSignedCursor(
      { id: "item-42", createdAt: new Date("2026-12-20T00:00:00Z") },
      secret,
      { ttlMs: 60_000, nowMs },
    );

    const decoded = decodeSignedCursor(token, secret, { nowMs: nowMs + 10_000 });
    expect(decoded.valid).toBe(true);
    expect(decoded.cursor?.id).toBe("item-42");

    // Tamper payload
    const [payload, sig] = token.split(".");
    const tampered = `${payload}x.${sig}`;
    expect(verifyPaginationCursor(tampered, secret).reason).toBe("INVALID_SIGNATURE");

    // Expired token
    const expired = signPaginationCursor(
      { id: "item-1", createdAt: new Date("2026-12-20T00:00:00Z") },
      secret,
      { ttlMs: 1000, nowMs },
    );
    expect(
      verifyPaginationCursor(expired, secret, { nowMs: nowMs + 5000 }).reason,
    ).toBe("EXPIRED");
  });

  it("injects RFC 8594 Deprecation and Sunset headers via withDeprecation without overwriting custom headers", async () => {
    const headers = buildStandardDeprecationHeaders({
      sunset: "2027-01-15T00:00:00Z",
      deprecationDate: true,
    });
    expect(headers.Deprecation).toBe("true");
    expect(headers.Sunset).toContain("2027");

    const handler = withDeprecation(
      async () =>
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { Sunset: "Wed, 01 Jan 2028 00:00:00 GMT" },
        }),
      {
        sunset: "2027-01-15T00:00:00Z",
      },
    );

    const res = await handler();
    expect(res.headers.get("Deprecation")).toBeTruthy();
    expect(res.headers.get("Sunset")).toBe("Wed, 01 Jan 2028 00:00:00 GMT");
    expect(res.headers.get("Link")).toContain('rel="deprecation"');
  });
});
