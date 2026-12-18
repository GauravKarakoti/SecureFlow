import { describe, expect, it } from "vitest";
import {
  analyzeUnicodeHardening,
  analyzeUnicodeHardeningLine,
  runUnicodeHardeningRules,
} from "./unicode-hardening";
import { runUnicodeSecurityRules } from "./unicode-rules";

describe("unicode-hardening (#2692)", () => {
  it("detects Trojan Source RLO/LRI bidirectional control characters", () => {
    const patch = [
      "@@ -1,2 +1,3 @@",
      " const access = 'user';",
      "+const isAdmin = false; // \u202E } if (isAdmin) { \u202C",
      "+const safe = 'ok';",
    ].join("\n");

    const matches = analyzeUnicodeHardening(patch);
    expect(matches).toHaveLength(1);
    expect(matches[0].kind).toBe("bidi-override");
    expect(matches[0].cwe).toBe("CWE-1007");
    expect(matches[0].severity).toBe("critical");
    expect(matches[0].codePoints).toEqual(["U+202E", "U+202C"]);
  });

  it("detects mixed-script Cyrillic/Greek homoglyphs in Latin identifiers", () => {
    const line = "const p\u0430sswordCheck = true;"; // Cyrillic small a (U+0430)
    const matches = analyzeUnicodeHardeningLine(line, 12);
    expect(matches).toHaveLength(1);
    expect(matches[0].kind).toBe("mixed-script-homoglyph");
    expect(matches[0].severity).toBe("high");
    expect(matches[0].codePoints).toContain("U+0430(~a)");
  });

  it("ignores pure ASCII and pure non-Latin tokens without Latin mixing", () => {
    expect(analyzeUnicodeHardeningLine("const normalVar = 42;", 1)).toEqual([]);
    expect(analyzeUnicodeHardeningLine("const msg = 'Привет';", 2)).toEqual([]);
  });

  it("produces fingerprinted ScanFindings and integrates with runUnicodeSecurityRules", () => {
    const files = [
      {
        filename: "src/auth/check.ts",
        status: "modified" as const,
        additions: 1,
        deletions: 0,
        patch: [
          "@@ -10,1 +10,2 @@",
          " export function verify() {",
          "+  const \u0430dmin = true; // \u2066hidden\u2069",
          " }",
        ].join("\n"),
      },
    ];

    const standalone = runUnicodeHardeningRules(files, {
      repositoryId: "repo-2692",
    });
    expect(standalone.length).toBe(2);
    expect(standalone.every((f) => Boolean(f.fingerprint))).toBe(true);

    const integrated = runUnicodeSecurityRules(files);
    expect(integrated.length).toBeGreaterThanOrEqual(1);
  });
});
