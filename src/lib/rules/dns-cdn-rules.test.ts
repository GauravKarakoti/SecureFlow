import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import { parseSecureFlowConfig, resolveDnsCdnRuleOptions } from "@/lib/scanner/gate-config";
import { DNS_CDN_ROTATION_URLS, DNS_CDN_RULE_IDS, runDnsCdnRules } from "./dns-cdn-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("DNS & CDN Provider Token Rules (#3069)", () => {
  it("detects leaked credentials across all 5 DNS/CDN providers with rotation links and masked values", () => {
    const cfToken = "cf_tok_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3q";
    const cfGlobal = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1";
    const gdKey = "gd9Q7wR5tY3uI1oP8aS6dF4g";
    const gdSecret = "gdSec3eR8tY6uI4oP2aS9dF7gH5jK";
    const ncKey = "4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f";
    const fastlyToken = "fSt9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC";
    const akamaiClientToken = "akab-9Q7wR5tY3uI1oP8a-S6dF4gH2jK0lZ9xC";
    const akamaiClientSecret = "Qk9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1e=";
    const akamaiAccessToken = "akab-7P5kM3qW1eR8tY6u-I4oA2sD9fG1hJ3kL";

    const cases = [
      {
        ruleId: DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN,
        filename: "dns-cloudflare.vulnerable.env",
        expectedCount: 2,
        secrets: [cfToken, cfGlobal],
      },
      {
        ruleId: DNS_CDN_RULE_IDS.GODADDY_KEY,
        filename: "dns-godaddy.vulnerable.ts",
        expectedCount: 1,
        secrets: [gdKey, gdSecret],
      },
      {
        ruleId: DNS_CDN_RULE_IDS.NAMECHEAP_KEY,
        filename: "dns-namecheap.vulnerable.env",
        expectedCount: 1,
        secrets: [ncKey],
      },
      {
        ruleId: DNS_CDN_RULE_IDS.FASTLY_TOKEN,
        filename: "cdn-fastly.vulnerable.env",
        expectedCount: 1,
        secrets: [fastlyToken],
      },
      {
        ruleId: DNS_CDN_RULE_IDS.AKAMAI_EDGEGRID,
        filename: "cdn-akamai-edgerc.vulnerable.edgerc",
        expectedCount: 3,
        secrets: [akamaiClientToken, akamaiClientSecret, akamaiAccessToken],
      },
    ];

    for (const c of cases) {
      const content = readFixture(c.filename);
      const findings = runDnsCdnRules([{ filename: c.filename, patch: toAddedPatch(content) }]);
      expect(findings).toHaveLength(c.expectedCount);
      for (const f of findings) {
        expect(f.matchedSignatures).toContain(c.ruleId);
        expect(f.description).toContain(DNS_CDN_ROTATION_URLS[c.ruleId]);
        expect(f.remediation).toContain(DNS_CDN_ROTATION_URLS[c.ruleId]);
        for (const secret of c.secrets) {
          expect(f.codeSnippet).not.toContain(secret);
          expect(f.description).not.toContain(secret);
        }
      }
    }
  });

  it("ignores Zone IDs, Account IDs, Service IDs, API usernames, EdgeGrid hosts, and safe negative fixtures", () => {
    const safeFixtures = [
      "dns-cloudflare.safe.env",
      "dns-godaddy.safe.ts",
      "dns-namecheap.safe.env",
      "cdn-fastly.safe.env",
      "cdn-akamai-edgerc.safe.edgerc",
    ];

    const files = safeFixtures.map((filename) => ({
      filename,
      patch: toAddedPatch(readFixture(filename)),
    }));
    expect(runDnsCdnRules(files)).toEqual([]);

    // Explicit non-secret identifier checks and unrelated hex digest checks
    expect(
      runDnsCdnRules([
        {
          filename: "src/infra/dns.ts",
          patch: toAddedPatch(
            [
              'const CLOUDFLARE_ZONE_ID = "023e105f4ecef8ad9ca31a8372d0c353";',
              'const CLOUDFLARE_ACCOUNT_ID = "f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6";',
              'const FASTLY_SERVICE_ID = "5v2K3m9P1q7R8t2W4y6Z8a0C2e";',
              'const NAMECHEAP_API_USER = "my_company_user";',
              'const shaDigest = "4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f";',
            ].join("\n"),
          ),
        },
      ]),
    ).toEqual([]);
  });

  it("detects contextual headers & URL query forms while rejecting unrelated context", () => {
    const contextual = runDnsCdnRules([
      {
        filename: "scripts/purge.ts",
        patch: toAddedPatch(
          [
            "// Fastly + Cloudflare + Namecheap purge helper",
            'fetch("https://api.fastly.com/service/123/purge_all", { headers: { "Fastly-Key": "fSt_Key_9Q7wR5tY3uI1oP8aS6dF4gH2jK" } });',
            'fetch("https://api.cloudflare.com/client/v4/zones", { headers: { "X-Auth-Key": "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9" } });',
            'const ncUrl = "https://api.namecheap.com/xml.response?ApiUser=ops&ApiKey=4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f&Command=namecheap.domains.getList";',
          ].join("\n"),
        ),
      },
    ]);
    expect(contextual).toHaveLength(3);
    expect(
      contextual.some((f) => f.matchedSignatures?.includes(DNS_CDN_RULE_IDS.FASTLY_TOKEN)),
    ).toBe(true);
    expect(
      contextual.some((f) => f.matchedSignatures?.includes(DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN)),
    ).toBe(true);
    expect(
      contextual.some((f) => f.matchedSignatures?.includes(DNS_CDN_RULE_IDS.NAMECHEAP_KEY)),
    ).toBe(true);
  });

  it("masks all DNS/CDN token formats in maskFindingText & scrubCredentials and supports disable controls", () => {
    const samples = [
      "CLOUDFLARE_API_TOKEN=cf_tok_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3q",
      "Authorization: sso-key gd9Q7wR5tY3uI1oP8aS6dF4g:gdSec3eR8tY6uI4oP2aS9dF7gH5jK",
      "NAMECHEAP_API_KEY=4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f",
      "FASTLY_API_TOKEN=fSt9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC",
      "client_token = akab-9Q7wR5tY3uI1oP8a-S6dF4gH2jK0lZ9xC",
    ];

    for (const line of samples) {
      const masked = maskFindingText(line);
      expect(masked).toContain(REDACTION_PLACEHOLDER);
      const tokenVal = line.includes("sso-key ")
        ? "gdSec3eR8tY6uI4oP2aS9dF7gH5jK"
        : line.split(/[:=]\s*/).pop()!;
      expect(masked).not.toContain(tokenVal);

      const scrubbed = scrubCredentials(line);
      expect(scrubbed).not.toContain(tokenVal);
    }

    const cfFile = {
      filename: ".env",
      patch: toAddedPatch("CLOUDFLARE_API_TOKEN=cf_tok_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3q"),
    };
    expect(runDnsCdnRules([cfFile], { enabled: false })).toEqual([]);
    expect(
      runDnsCdnRules([cfFile], { disabledRules: [DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN] }),
    ).toEqual([]);

    expect(
      resolveDnsCdnRuleOptions(parseSecureFlowConfig(JSON.stringify({ dnsCdnRulesEnabled: false })))
        .enabled,
    ).toBe(false);
    expect(
      resolveDnsCdnRuleOptions(parseSecureFlowConfig(JSON.stringify({ rules: { dnsCdn: false } })))
        .enabled,
    ).toBe(false);
    expect(
      resolveDnsCdnRuleOptions(
        parseSecureFlowConfig(
          JSON.stringify({ rules: { disabledRules: [DNS_CDN_RULE_IDS.FASTLY_TOKEN] } }),
        ),
      ).disabledRules,
    ).toContain(DNS_CDN_RULE_IDS.FASTLY_TOKEN);

    expect(runDnsCdnRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
