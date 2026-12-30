import { describe, expect, it } from "vitest";
import {
  CanonicalJsonGuardError,
  assertSafeCanonicalPayload,
  canonicalizeLossFreeValue,
  inspectCanonicalPayloadSafety,
  serializeCanonicalJson,
} from "./safe-canonical-json";
import { canonicalJsonWithBigInt, jsonWithBigInt } from "./bigint";
import { canonicalJsonPayloadSchema } from "@/lib/validation/schemas";

describe("safe canonical JSON serializer & depth-bounded payload guard", () => {
  it("serializes large 64-bit BigInts and Dates loss-free with deterministic key ordering", () => {
    const a = {
      zDate: new Date("2026-03-01T10:20:30.400Z"),
      aBig: BigInt("900719925474099312345"),
      nested: {
        b: 2,
        a: 1,
        ignored: undefined,
      },
      items: [BigInt(-42), undefined, "ok"],
    };
    const b = {
      items: [BigInt(-42), undefined, "ok"],
      nested: {
        a: 1,
        b: 2,
      },
      aBig: BigInt("900719925474099312345"),
      zDate: new Date("2026-03-01T10:20:30.400Z"),
    };

    const jsonA = serializeCanonicalJson(a);
    const jsonB = serializeCanonicalJson(b);

    expect(jsonA).toBe(jsonB);
    expect(jsonA).toBe(
      '{"aBig":"900719925474099312345","items":["-42",null,"ok"],"nested":{"a":1,"b":2},"zDate":"2026-03-01T10:20:30.400Z"}',
    );
  });

  it("allows shared non-cyclic DAG references while rejecting true circular graphs", () => {
    const shared = { id: BigInt(99) };
    const dag = { left: shared, right: shared };
    expect(inspectCanonicalPayloadSafety(dag).safe).toBe(true);
    expect(canonicalizeLossFreeValue(dag)).toEqual({
      left: { id: "99" },
      right: { id: "99" },
    });

    const cyclic: Record<string, unknown> = { id: 1 };
    cyclic.self = cyclic;
    const report = inspectCanonicalPayloadSafety(cyclic);
    expect(report.safe).toBe(false);
    expect(report.issues[0]?.code).toBe("CYCLE_DETECTED");
    expect(() => assertSafeCanonicalPayload(cyclic)).toThrow(CanonicalJsonGuardError);
  });

  it("enforces maxDepth and maxKeys bounds", () => {
    const deep = { a: { b: { c: { d: 1 } } } };
    const okReport = inspectCanonicalPayloadSafety(deep, { maxDepth: 4 });
    expect(okReport.safe).toBe(true);

    const tooDeep = inspectCanonicalPayloadSafety(deep, { maxDepth: 2 });
    expect(tooDeep.safe).toBe(false);
    expect(tooDeep.issues[0]?.code).toBe("DEPTH_EXCEEDED");

    const wide = { k1: 1, k2: 2, k3: 3, k4: 4 };
    const tooWide = inspectCanonicalPayloadSafety(wide, { maxKeys: 3 });
    expect(tooWide.safe).toBe(false);
    expect(tooWide.issues[0]?.code).toBe("KEY_LIMIT_EXCEEDED");
  });

  it("rejects prototype-pollution keys, invalid Dates, and non-finite numbers", () => {
    const protoPayload = JSON.parse('{"__proto__":{"admin":true},"ok":1}');
    const protoReport = inspectCanonicalPayloadSafety(protoPayload);
    expect(protoReport.safe).toBe(false);
    expect(protoReport.issues[0]?.code).toBe("PROTOTYPE_POLLUTION_KEY");

    const ctorPayload = { nested: { constructor: "bad" } };
    expect(inspectCanonicalPayloadSafety(ctorPayload).issues[0]?.code).toBe(
      "PROTOTYPE_POLLUTION_KEY",
    );

    const invalidDateReport = inspectCanonicalPayloadSafety({ ts: new Date("invalid") });
    expect(invalidDateReport.safe).toBe(false);
    expect(invalidDateReport.issues[0]?.code).toBe("INVALID_DATE");

    const nanReport = inspectCanonicalPayloadSafety({ score: Number.NaN });
    expect(nanReport.safe).toBe(false);
    expect(nanReport.issues[0]?.code).toBe("NON_FINITE_NUMBER");
  });

  it("integrates into jsonWithBigInt, canonicalJsonWithBigInt, and canonicalJsonPayloadSchema", async () => {
    const res = canonicalJsonWithBigInt(
      { z: 1, a: BigInt("9007199254740999"), ts: new Date("2026-04-01T00:00:00.000Z") },
      { status: 201 },
    );
    expect(res.status).toBe(201);
    expect(await res.text()).toBe('{"a":"9007199254740999","ts":"2026-04-01T00:00:00.000Z","z":1}');

    const cyclic: Record<string, unknown> = { ok: true };
    cyclic.loop = cyclic;
    expect(() => jsonWithBigInt(cyclic)).toThrow(CanonicalJsonGuardError);

    const schema = canonicalJsonPayloadSchema({ maxDepth: 2 });
    expect(schema.safeParse({ a: { b: 1 } }).success).toBe(true);
    expect(schema.safeParse({ a: { b: { c: 1 } } }).success).toBe(false);
    expect(schema.safeParse(JSON.parse('{"__proto__":{}}')).success).toBe(false);
  });
});
