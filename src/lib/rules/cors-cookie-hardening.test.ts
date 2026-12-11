import { describe, expect, it } from "vitest";
import { analyzeCorsCookieHardening } from "./cors-cookie-hardening";

describe("cors-cookie-hardening (#2690)", () => {
  it("flags wildcard CORS with credentials, origin reflection, and insecure cookie flags", () => {
    const findings = analyzeCorsCookieHardening([
      {
        filename: "src/api/headers.ts",
        patch: [
          "@@ -1,1 +1,5 @@",
          "+res.setHeader('Access-Control-Allow-Origin', '*');",
          "+res.setHeader('Access-Control-Allow-Credentials', 'true');",
          "+res.setHeader('Access-Control-Allow-Origin', req.headers.origin);",
          "+res.cookie('sid', token, { httpOnly: false, secure: false });",
        ].join("\n"),
      },
    ]);

    expect(findings.map((f) => f.ruleId)).toEqual([
      "CORS_WILDCARD_WITH_CREDENTIALS",
      "CORS_UNVALIDATED_ORIGIN_REFLECTION",
      "COOKIE_INSECURE_FLAG",
    ]);
    expect(findings[0]?.cwe).toBe("CWE-942");
    expect(findings[2]?.cwe).toBe("CWE-614");
  });

  it("allows hardened cookies and explicit origin checks", () => {
    const findings = analyzeCorsCookieHardening([
      {
        filename: "src/api/safe-headers.ts",
        patch: [
          "@@ -1,1 +1,2 @@",
          "+res.cookie('sid', token, { httpOnly: true, secure: true, sameSite: 'lax' });",
        ].join("\n"),
      },
    ]);
    expect(findings).toEqual([]);
  });
});
