import { describe, expect, it } from "vitest";
import {
  PRIVATE_CACHE_CONTROL,
  canonicalJsonStringify,
  conditionalJsonResponse,
  generateWeakEtag,
  matchesIfNoneMatch,
  parseIfNoneMatch,
} from "./etag";

describe("weak ETag utilities (#2652)", () => {
  it("serializes canonical JSON deterministically regardless of key order", () => {
    const a = canonicalJsonStringify({ b: 2, a: { d: true, c: "hello" }, omitted: undefined });
    const b = canonicalJsonStringify({ a: { c: "hello", d: true }, b: 2 });
    expect(a).toBe(b);
  });

  it('generates weak ETags in W/"..." format that change when data mutates', () => {
    const tag1 = generateWeakEtag({ count: 2, updatedAt: new Date("2026-12-01T00:00:00Z") });
    const tag2 = generateWeakEtag({ updatedAt: new Date("2026-12-01T00:00:00Z"), count: 2 });
    const tagChanged = generateWeakEtag({
      count: 3,
      updatedAt: new Date("2026-12-01T00:00:00Z"),
    });

    expect(tag1).toMatch(/^W\/"[0-9a-f]{32}"$/);
    expect(tag1).toBe(tag2);
    expect(tagChanged).not.toBe(tag1);
  });

  it("parses and weakly matches If-None-Match headers including lists and wildcards", () => {
    const current = 'W/"deadbeef0123456789abcdef01234567"';

    expect(parseIfNoneMatch(null)).toEqual([]);
    expect(parseIfNoneMatch(`"other", ${current}`)).toEqual(['"other"', current]);

    expect(matchesIfNoneMatch(current, current)).toBe(true);
    expect(matchesIfNoneMatch('"deadbeef0123456789abcdef01234567"', current)).toBe(true);
    expect(matchesIfNoneMatch(`"stale", ${current}`, current)).toBe(true);
    expect(matchesIfNoneMatch("*", current)).toBe(true);
    expect(matchesIfNoneMatch('"stale"', current)).toBe(false);
    expect(matchesIfNoneMatch("", current)).toBe(false);
  });

  it("returns 200 with Cache-Control: private and weak ETag, then 304 on matching If-None-Match", async () => {
    const payload = { items: [{ id: "f-1", severity: "HIGH" }], total: 1 };

    const firstRes = conditionalJsonResponse(
      new Request("https://secureflow.test/api/findings"),
      payload,
      {
        headers: {
          "Content-Disposition": 'attachment; filename="test.json"',
        },
      },
    );

    expect(firstRes.status).toBe(200);
    const etag = firstRes.headers.get("ETag");
    expect(etag).toMatch(/^W\/"[0-9a-f]{32}"$/);
    expect(firstRes.headers.get("Cache-Control")).toBe(PRIVATE_CACHE_CONTROL);
    expect(firstRes.headers.get("Cache-Control")).toContain("private");
    expect(firstRes.headers.get("Vary")).toContain("Cookie");
    expect(firstRes.headers.get("Vary")).toContain("Authorization");
    expect(firstRes.headers.get("Content-Disposition")).toBe('attachment; filename="test.json"');
    expect(await firstRes.json()).toEqual(payload);

    const conditionalRes = conditionalJsonResponse(
      new Request("https://secureflow.test/api/findings", {
        headers: { "If-None-Match": etag! },
      }),
      payload,
      {
        headers: {
          "Content-Disposition": 'attachment; filename="test.json"',
        },
      },
    );

    expect(conditionalRes.status).toBe(304);
    expect(conditionalRes.headers.get("ETag")).toBe(etag);
    expect(conditionalRes.headers.get("Cache-Control")).toBe(PRIVATE_CACHE_CONTROL);
    expect(conditionalRes.headers.get("Content-Disposition")).toBeNull();
    expect(await conditionalRes.text()).toBe("");
  });

  it("returns 200 with a new ETag when payload changes despite stale If-None-Match", async () => {
    const initialRes = conditionalJsonResponse(
      new Request("https://secureflow.test/api/findings"),
      { items: [{ id: "f-1" }] },
    );
    const initialEtag = initialRes.headers.get("ETag")!;

    const updatedRes = conditionalJsonResponse(
      new Request("https://secureflow.test/api/findings", {
        headers: { "If-None-Match": initialEtag },
      }),
      { items: [{ id: "f-1" }, { id: "f-2" }] },
    );

    expect(updatedRes.status).toBe(200);
    const updatedEtag = updatedRes.headers.get("ETag");
    expect(updatedEtag).toMatch(/^W\/"[0-9a-f]{32}"$/);
    expect(updatedEtag).not.toBe(initialEtag);
  });
});
