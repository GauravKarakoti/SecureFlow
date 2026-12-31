import { describe, expect, it } from "vitest";
import { normalizeW3cTraceState, scrubTelemetrySpanAttributes } from "./tracestate-pii-guard";
import { withRedactedSpanAttributes } from "./index";
import { correlateSpansWithTraceState } from "./span-correlator";

describe("tracestate-pii-guard (#3389)", () => {
  it("normalizes W3C tracestate dropping malformed pairs, deduplicating keys, and enforcing 32 entries & 512 bytes", () => {
    const oversizedVendor = `giant=${"a".repeat(600)}`;
    const dupHeader = [
      "vendor1=first",
      "bad_entry_no_equals",
      "INVALID KEY=1",
      "vendor1=dup",
      oversizedVendor,
      "vendor2=ok",
    ].join(", ");

    const norm = normalizeW3cTraceState(dupHeader, "scan42");
    expect(norm.droppedMalformedCount).toBe(3);
    expect(norm.entries.map((e) => `${e.key}=${e.value}`)).toEqual([
      "secureflow=scan42",
      "vendor1=first",
      "vendor2=ok",
    ]);

    const manyEntries = Array.from({ length: 40 }, (_, i) => `v${i}=val${i}`).join(",");
    const capped = normalizeW3cTraceState(manyEntries, "head");
    expect(capped.entries.length).toBeLessThanOrEqual(32);
    expect(capped.byteLength).toBeLessThanOrEqual(512);
    expect(capped.entries[0]?.key).toBe("secureflow");
    expect(capped.evictedForLimitCount).toBeGreaterThanOrEqual(9);
  });

  it("scrubs URLs, query tokens, Bearer headers, GitHub/SF tokens, and emails without mutating callers", () => {
    const ghToken = ["ghs", "1234567890abcdefABCDEF"].join("_");
    const sfToken = ["sft", "abcdef0123456789abcdef"].join("_");
    const original = {
      "http.url": `https://ci:supersecret@git.example.com/repo.git?access_token=${ghToken}&code=oauth123`,
      "error.object": new Error(`Bearer my-secret-jwt-value for alice@example.com with ${sfToken}`),
      nested: [{ detail: `leak ${ghToken}` }],
      safeCount: 5,
    };

    const scrubbed = scrubTelemetrySpanAttributes(original);
    const serialized = JSON.stringify(scrubbed);
    expect(serialized).not.toContain("supersecret");
    expect(serialized).not.toContain(ghToken);
    expect(serialized).not.toContain(sfToken);
    expect(serialized).not.toContain("alice@example.com");
    expect(serialized).not.toContain("oauth123");
    expect(serialized).not.toContain("my-secret-jwt-value");
    expect(scrubbed.safeCount).toBe(5);
    // Original object untouched
    expect(original["http.url"]).toContain("supersecret");
  });

  it("integrates attribute scrubbing into tracing/index and tracestate normalization into span-correlator", () => {
    const ghToken = ["ghp", "abcdef1234567890abcdef"].join("_");
    const redacted = withRedactedSpanAttributes({
      "db.statement": `SELECT * FROM users WHERE email = 'dev@acme.test' AND tok = '${ghToken}'`,
      "scan.id": "s-99",
    });
    expect(String(redacted["db.statement"])).toContain("[REDACTED_EMAIL]");
    expect(String(redacted["db.statement"])).toContain("[REDACTED_GH_TOKEN]");
    expect(redacted["scan.id"]).toBe("s-99");

    const correlated = correlateSpansWithTraceState(
      [
        { scanId: "s1", traceId: "t1", stage: "fetch-diff", durationMs: 120 },
        { scanId: "s1", traceId: "t1", stage: "deterministic-rules", durationMs: 220 },
      ],
      {
        traceStateHeader: "othervendor=v1, bad entry",
        secureflowVendorEntry: "t1",
      },
    );
    expect(correlated.traceState.header).toBe("secureflow=t1,othervendor=v1");
    expect(correlated.traceState.droppedMalformedCount).toBe(1);
    expect(correlated.report.traces).toHaveLength(1);
  });
});
