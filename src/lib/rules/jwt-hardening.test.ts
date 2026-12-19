import { describe, expect, it } from "vitest";
import { analyzeJwtHardening } from "./jwt-hardening";

describe("jwt-hardening (#2626)", () => {
  it("flags alg=none, jwt.decode(), ignoreExpiration, and weak hardcoded HMAC secrets", () => {
    const findings = analyzeJwtHardening([
      {
        filename: "src/auth/token.ts",
        patch: [
          "@@ -1,1 +1,5 @@",
          "+const opts = { algorithms: ['none'], ignoreExpiration: true };",
          "+const claims = jwt.decode(token);",
          "+const signed = jwt.sign(payload, 'dev-secret-123');",
        ].join("\n"),
      },
    ]);

    expect(findings.map((f) => f.ruleId)).toEqual([
      "JWT_ALG_NONE_ACCEPTED",
      "JWT_IGNORE_EXPIRATION",
      "JWT_UNVERIFIED_DECODE",
      "JWT_WEAK_HARDCODED_HMAC",
    ]);
    expect(findings[0]?.cwe).toBe("CWE-347");
    expect(findings[3]?.cwe).toBe("CWE-327");
    expect(findings[3]?.codeSnippet).not.toContain("dev-secret-123");
  });

  it("allows jwt.verify with env secret and explicit RS256 algorithm", () => {
    const findings = analyzeJwtHardening([
      {
        filename: "src/auth/verify.ts",
        patch: [
          "@@ -1,1 +1,2 @@",
          "+const decoded = jwt.verify(token, process.env.JWT_PUBLIC_KEY!, { algorithms: ['RS256'] });",
        ].join("\n"),
      },
    ]);
    expect(findings).toEqual([]);
  });
});
