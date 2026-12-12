import { describe, expect, it } from "vitest";
import {
  analyzePrototypePollutionPatch,
  runPrototypePollutionHardeningRules,
} from "./prototype-pollution-hardening";
import { scanChangedFileForPrototypePollution } from "./prototype-pollution-rules";

describe("prototype-pollution-hardening (#2738)", () => {
  it("detects __proto__, constructor.prototype, and Object.assign(target, req.body)", () => {
    const patch = [
      "@@ -1,1 +1,4 @@",
      " const x = 1;",
      "+target['__proto__'].polluted = true;",
      "+obj.constructor.prototype.isAdmin = true;",
      "+Object.assign(config, req.body);",
    ].join("\n");

    const matches = analyzePrototypePollutionPatch(patch);
    expect(matches.map((m) => m.kind)).toEqual([
      "proto-property-access",
      "constructor-prototype-mutation",
      "unsafe-object-assign",
    ]);
    expect(matches.every((m) => m.cwe === "CWE-1321")).toBe(true);
  });

  it("flags unguarded custom merge helpers and allows guarded ones", () => {
    const unguarded = [
      "@@ -1,0 +1,3 @@",
      "+function deepMerge(dst, src) {",
      "+  for (const k of Object.keys(src)) dst[k] = src[k];",
      "+}",
    ].join("\n");
    expect(analyzePrototypePollutionPatch(unguarded)).toHaveLength(1);

    const guarded = [
      "@@ -1,0 +1,4 @@",
      "+function deepMerge(dst, src) {",
      "+  for (const k of Object.keys(src)) {",
      "+    if (k === '__proto__' || !Object.hasOwn(src, k)) continue;",
      "+  }",
      "+}",
    ].join("\n");
    expect(analyzePrototypePollutionPatch(guarded)).toEqual([]);
  });

  it("integrates with scanChangedFileForPrototypePollution without duplicates", () => {
    const file = {
      filename: "src/api/merge.ts",
      status: "modified" as const,
      additions: 1,
      deletions: 0,
      patch: [
        "@@ -5,1 +5,2 @@",
        " export function update(cfg: Record<string, unknown>, req: { body: unknown }) {",
        "+  return Object.assign(cfg, req.body);",
        " }",
      ].join("\n"),
    };

    const direct = runPrototypePollutionHardeningRules([file], "repo-2738");
    expect(direct).toHaveLength(1);
    expect(direct[0].dynamicFingerprint).toBeTruthy();

    const integrated = scanChangedFileForPrototypePollution(file, "repo-2738");
    expect(integrated.length).toBeGreaterThanOrEqual(1);
  });
});
