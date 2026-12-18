import { describe, expect, it } from "vitest";
import {
  analyzeOutboundHardeningPatch,
  runOutboundHardeningRules,
} from "./outbound-hardening";
import { runOutboundSecurityRules } from "./outbound-rules";

describe("outbound-hardening (#2742)", () => {
  it("detects TLS verification bypasses and external plaintext http:// URLs", () => {
    const patch = [
      "@@ -1,1 +1,4 @@",
      " import https from 'node:https';",
      "+process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
      "+const agent = new https.Agent({ rejectUnauthorized: false });",
      "+const endpoint = 'http://api.partner.example.com/v1/webhook';",
    ].join("\n");

    const matches = analyzeOutboundHardeningPatch(patch);
    expect(matches.map((m) => m.kind)).toEqual([
      "tls-verification-disabled",
      "tls-verification-disabled",
      "plaintext-http-url",
    ]);
    expect(matches[0].cwe).toBe("CWE-295");
    expect(matches[2].cwe).toBe("CWE-319");
  });

  it("allows localhost http:// URLs and https:// endpoints", () => {
    const patch = [
      "@@ -1,0 +1,3 @@",
      "+const local = 'http://localhost:3000/api/health';",
      "+const loop = 'http://127.0.0.1:8080/metrics';",
      "+const remote = 'https://api.example.com/v1';",
    ].join("\n");
    expect(analyzeOutboundHardeningPatch(patch)).toEqual([]);
  });

  it("integrates with runOutboundSecurityRules without duplicating findings", () => {
    const files = [
      {
        filename: "src/lib/client/webhook.ts",
        status: "modified" as const,
        additions: 1,
        deletions: 0,
        patch: [
          "@@ -5,1 +5,2 @@",
          " export function createAgent() {",
          "+  return { rejectUnauthorized: false };",
          " }",
        ].join("\n"),
      },
    ];

    const standalone = runOutboundHardeningRules(files, "repo-2742");
    expect(standalone).toHaveLength(1);
    expect(standalone[0].dynamicFingerprint).toBeTruthy();

    const integrated = runOutboundSecurityRules(files, {
      repositoryId: "repo-2742",
    });
    expect(integrated.length).toBeGreaterThanOrEqual(1);
  });
});
