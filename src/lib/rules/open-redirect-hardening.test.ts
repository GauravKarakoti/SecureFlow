import { describe, expect, it } from "vitest";
import { analyzeOpenRedirectHardening } from "./open-redirect-hardening";

describe("open-redirect-hardening (#2691)", () => {
  it("flags unvalidated redirect sinks and naive startsWith('/') checks", () => {
    const findings = analyzeOpenRedirectHardening([
      {
        filename: "src/app/auth/callback/route.ts",
        patch: [
          "@@ -1,1 +1,3 @@",
          "+if (next.startsWith('/')) return NextResponse.redirect(next);",
        ].join("\n"),
      },
    ]);

    expect(findings.map((f) => f.ruleId)).toEqual([
      "OPEN_REDIRECT_UNVALIDATED_SINK",
      "OPEN_REDIRECT_PROTOCOL_RELATIVE_BYPASS",
    ]);
    expect(findings.every((f) => f.cwe === "CWE-601")).toBe(true);
  });

  it("suppresses findings when strict relative guard rejects '//'", () => {
    const findings = analyzeOpenRedirectHardening([
      {
        filename: "src/app/auth/safe/route.ts",
        patch: [
          "@@ -1,1 +1,3 @@",
          "+if (next.startsWith('/') && !next.startsWith('//')) return NextResponse.redirect(next);",
        ].join("\n"),
      },
    ]);
    expect(findings).toEqual([]);
  });
});
