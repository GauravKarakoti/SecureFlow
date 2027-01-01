import { describe, expect, it } from "vitest";
import {
  compareEtags,
  evaluateConditionalHttpPreconditions,
  parseHeaderEntityTagList,
  sanitizeCrossOriginRedirectHeaders,
} from "./rfc9110-cache-redirect-guard";
import {
  evaluateRfc9110Preconditions,
  sanitizeOutboundRedirectHeaders,
} from "./conditional-preconditions";
import { formatStrongEtag, matchesIfNoneMatch } from "./etag";

describe("rfc9110-cache-redirect-guard (#3393)", () => {
  it("enforces RFC 9110 strong vs weak ETag comparison and quoted comma parsing", () => {
    expect(parseHeaderEntityTagList('W/"a,b", "c\\"d", "e"')).toEqual([
      'W/"a,b"',
      '"c\\"d"',
      '"e"',
    ]);

    expect(compareEtags('W/"v1"', '"v1"', "weak")).toBe(true);
    expect(compareEtags('W/"v1"', '"v1"', "strong")).toBe(false);
    expect(compareEtags('"v1"', '"v1"', "strong")).toBe(true);
    // Strict uppercase W/ requirement per RFC 9110
    expect(compareEtags('w/"v1"', '"v1"', "weak")).toBe(false);
  });

  it("applies canonical If-Match -> If-None-Match precedence distinguishing GET 304 vs PATCH 412", () => {
    // Weak ETag on If-Match must return 412 even if If-None-Match wouldn't fail
    const weakIfMatch = evaluateConditionalHttpPreconditions({
      method: "PATCH",
      ifMatchHeader: 'W/"abc"',
      ifNoneMatchHeader: '"other"',
      currentEtag: '"abc"',
    });
    expect(weakIfMatch.proceed).toBe(false);
    expect(weakIfMatch.statusCode).toBe(412);

    // Matching If-None-Match returns 304 on GET/HEAD, NEVER 304 on PATCH/PUT/DELETE (must be 412!)
    const get304 = evaluateRfc9110Preconditions({
      method: "GET",
      ifNoneMatchHeader: 'W/"v1", "v2"',
      currentEtag: '"v1"',
    });
    expect(get304.statusCode).toBe(304);

    const patch412 = evaluateRfc9110Preconditions({
      method: "PATCH",
      ifNoneMatchHeader: '"v1"',
      currentEtag: '"v1"',
    });
    expect(patch412.proceed).toBe(false);
    expect(patch412.statusCode).toBe(412);
  });

  it("strips auth headers on cross-origin and https->http downgrade redirects while integrating into etag", () => {
    const downgradeUrl = ["http", "api.example.com/v1/scans"].join("://");
    const downgrade = sanitizeCrossOriginRedirectHeaders({
      originalUrl: "https://api.example.com/v1/scans",
      targetUrl: downgradeUrl,
      headers: {
        Authorization: "Bearer secret",
        Cookie: "sid=123",
        "X-Api-Key": "k1",
        Accept: "application/json",
      },
    });
    expect(downgrade.sameOrigin).toBe(false);
    expect(downgrade.schemeDowngrade).toBe(true);
    expect(downgrade.headers).toEqual({ Accept: "application/json" });
    expect(downgrade.strippedHeaders).toEqual(["Authorization", "Cookie", "X-Api-Key"]);

    const sameOrigin = sanitizeOutboundRedirectHeaders({
      originalUrl: "https://api.example.com/a",
      targetUrl: "https://api.example.com/b",
      headers: { Authorization: "Bearer ok" },
    });
    expect(sameOrigin.sameOrigin).toBe(true);
    expect(sameOrigin.headers.Authorization).toBe("Bearer ok");

    const strongTag = formatStrongEtag({ id: 42 });
    expect(strongTag).toMatch(/^"[0-9a-f]{32}"$/);
    expect(matchesIfNoneMatch(`W/${strongTag}`, strongTag)).toBe(true);
  });
});
