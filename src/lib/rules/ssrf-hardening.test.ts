import { describe, expect, it } from "vitest";
import { analyzeSsrfHardening } from "./ssrf-hardening";

describe("ssrf-hardening (#2627)", () => {
  it("flags unguarded HTTP sinks and naive startsWith URL checks", () => {
    const findings = analyzeSsrfHardening([
      {
        filename: "src/api/proxy.ts",
        patch: [
          "@@ -1,1 +1,4 @@",
          "+if (!req.query.url.startsWith('https://api.example.com')) throw new Error('bad');",
          "+const res = await fetch(req.query.url);",
        ].join("\n"),
      },
    ]);

    expect(findings.map((f) => f.ruleId)).toEqual([
      "SSRF_WEAK_PREFIX_CHECK",
      "SSRF_UNVALIDATED_HTTP_SINK",
    ]);
    expect(findings[0]?.cwe).toBe("CWE-918");
    expect(findings[1]?.cwe).toBe("CWE-918");
  });

  it("allows guarded fetch calls with redirect: 'manual'", () => {
    const findings = analyzeSsrfHardening([
      {
        filename: "src/api/safe-proxy.ts",
        patch: [
          "@@ -1,1 +1,2 @@",
          "+const res = await fetch(targetUrl, { redirect: 'manual' });",
        ].join("\n"),
      },
    ]);
    expect(findings).toEqual([]);
  });
});
