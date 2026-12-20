import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import {
  SAAS_PROVIDER_REVOCATION_URLS,
  SAAS_TOKEN_RULE_IDS,
  runSaasTokenRules,
} from "./saas-token-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Business SaaS API Token Rules (#2989)", () => {
  it("detects prefixed and context-bound tokens across all 9 providers, masks them, and includes revocation URLs", () => {
    const atlassianTok = ["ATATT", "3xFfGF0AbCdEfGhIjKlMnOpQrStUvWxYz998877"].join("");
    const airtableTok = [
      "pat",
      "AbCdEfGhIj1234.",
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ].join("");
    const hubspotTok = ["pat", "na1", "11111111-2222-3333-4444-555555555555"].join("-");
    const salesforceSession = [
      "00D",
      "123456789ABCD!AQ",
      "AbCdEfGhIjKlMnOpQrStUvWxYz99887766",
    ].join("");
    const auth0Secret = ["Auth0M2MSecret", "AbCdEfGhIjKlMnOpQrSt99887766"].join("");
    const oktaTok = ["00", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCD"].join("");
    const zendeskTok = ["ZendeskApiTok", "AbCdEfGhIjKlMnOp998877"].join("");
    const shopifyTok = ["shpat", "0123456789abcdef0123456789abcdef"].join("_");
    const shopifySecret = ["shpss", "0123456789abcdef0123456789abcdef"].join("_");
    const notionTok = ["ntn", "1234567890AbCdEfGhIjKlMnOpQrStUvWxYz1234"].join("_");
    const notionLegacyTok = ["secret", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd"].join("_");

    const cases = [
      {
        provider: "Atlassian",
        ruleId: SAAS_TOKEN_RULE_IDS.ATLASSIAN_TOKEN,
        filename: "scripts/jira-sync.ts",
        code: `const jiraAuth = "${atlassianTok}";`,
        secret: atlassianTok,
      },
      {
        provider: "Airtable",
        ruleId: SAAS_TOKEN_RULE_IDS.AIRTABLE_PAT,
        filename: "scripts/airtable.ts",
        code: `const apiKey = "${airtableTok}";`,
        secret: airtableTok,
      },
      {
        provider: "HubSpot",
        ruleId: SAAS_TOKEN_RULE_IDS.HUBSPOT_TOKEN,
        filename: "src/crm/hubspot.ts",
        code: `const hubspotToken = "${hubspotTok}";`,
        secret: hubspotTok,
      },
      {
        provider: "Salesforce",
        ruleId: SAAS_TOKEN_RULE_IDS.SALESFORCE_SECRET,
        filename: "src/crm/salesforce.ts",
        code: `const sessionId = "${salesforceSession}";`,
        secret: salesforceSession,
      },
      {
        provider: "Auth0",
        ruleId: SAAS_TOKEN_RULE_IDS.AUTH0_SECRET,
        filename: "src/auth/auth0.ts",
        code: `const auth0 = new ManagementClient({ domain: "corp.us.auth0.com", clientSecret: "${auth0Secret}" });`,
        secret: auth0Secret,
      },
      {
        provider: "Okta",
        ruleId: SAAS_TOKEN_RULE_IDS.OKTA_TOKEN,
        filename: "src/auth/okta.ts",
        code: `headers: { Authorization: "SSWS ${oktaTok}" }`,
        secret: oktaTok,
      },
      {
        provider: "Zendesk",
        ruleId: SAAS_TOKEN_RULE_IDS.ZENDESK_TOKEN,
        filename: "scripts/zendesk-export.sh",
        code: `curl -u "ops@example.com/token:${zendeskTok}" https://example.zendesk.com/api/v2/tickets.json`,
        secret: zendeskTok,
      },
      {
        provider: "Shopify",
        ruleId: SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN,
        filename: "src/commerce/shopify.ts",
        code: `headers: { "X-Shopify-Access-Token": "${shopifyTok}" }`,
        secret: shopifyTok,
      },
      {
        provider: "Shopify Shared Secret",
        ruleId: SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN,
        filename: "src/commerce/webhook.ts",
        code: `const SHOPIFY_API_SECRET = "${shopifySecret}";`,
        secret: shopifySecret,
      },
      {
        provider: "Notion",
        ruleId: SAAS_TOKEN_RULE_IDS.NOTION_TOKEN,
        filename: "src/docs/notion.ts",
        code: `const notionKey = "${notionTok}";`,
        secret: notionTok,
      },
      {
        provider: "Notion Legacy",
        ruleId: SAAS_TOKEN_RULE_IDS.NOTION_TOKEN,
        filename: "src/docs/notion-legacy.ts",
        code: `const auth = "${notionLegacyTok}";`,
        secret: notionLegacyTok,
      },
    ];

    for (const c of cases) {
      const findings = runSaasTokenRules([{ filename: c.filename, patch: toAddedPatch(c.code) }]);
      expect(findings, c.provider).toHaveLength(1);
      const f = findings[0]!;
      const expectedUrl = SAAS_PROVIDER_REVOCATION_URLS[c.ruleId];
      expect(f.matchedSignatures, c.provider).toContain(c.ruleId);
      expect(f.helpUrl, c.provider).toBe(expectedUrl);
      expect(f.remediation ?? "", c.provider).toContain(expectedUrl);
      expect(f.description, c.provider).toContain(c.provider.split(" ")[0]!);
      expect(f.description, c.provider).toContain(expectedUrl);
      expect(JSON.stringify(f), c.provider).not.toContain(c.secret);

      const masked = maskFindingText(c.code);
      expect(masked, c.provider).not.toContain(c.secret);
      expect(masked, c.provider).toContain(REDACTION_PLACEHOLDER);
    }

    const scrubbed = scrubCredentials(
      `tokens ${atlassianTok} ${airtableTok} ${hubspotTok} ${salesforceSession} ${shopifyTok} ${notionTok}`,
    );
    expect(scrubbed).not.toContain(atlassianTok);
    expect(scrubbed).not.toContain(hubspotTok);
    expect(scrubbed).not.toContain(shopifyTok);
    expect(scrubbed).not.toContain(notionTok);
  });

  it("ignores placeholders like YOUR_TOKEN, short values, and non-secret IDs across all 9 providers", () => {
    const safeFixture = readFixture("saas-tokens.safe.env");
    expect(
      runSaasTokenRules([
        { filename: ".env.example", patch: toAddedPatch(safeFixture) },
        {
          filename: "src/config/short.ts",
          patch: toAddedPatch(
            [
              `const ATLASSIAN_TOKEN = "short";`,
              `const OKTA_API_TOKEN = "YOUR_TOKEN";`,
              `const clientSecret = "generic_oauth_client_secret_value_123456";`,
            ].join("\n"),
          ),
        },
      ]),
    ).toEqual([]);
  });

  it("detects all 9 SaaS providers in the vulnerable disk fixture", () => {
    const vuln = readFixture("saas-tokens.vulnerable.env");
    const findings = runSaasTokenRules([
      { filename: ".env.production", patch: toAddedPatch(vuln) },
    ]);
    expect(findings).toHaveLength(9);

    const ids = new Set(findings.flatMap((f) => f.matchedSignatures ?? []));
    for (const id of Object.values(SAAS_TOKEN_RULE_IDS)) {
      expect(ids.has(id), `Expected ${id} in vulnerable fixture`).toBe(true);
    }
  });

  it("respects disable configuration and produces zero false positives across safe corpus", () => {
    const vuln = readFixture("saas-tokens.vulnerable.env");
    expect(
      runSaasTokenRules([{ filename: ".env", patch: toAddedPatch(vuln) }], { enabled: false }),
    ).toEqual([]);

    const disabledNotion = runSaasTokenRules([{ filename: ".env", patch: toAddedPatch(vuln) }], {
      disabledRules: [SAAS_TOKEN_RULE_IDS.NOTION_TOKEN],
    });
    expect(
      disabledNotion.some((f) => f.matchedSignatures?.includes(SAAS_TOKEN_RULE_IDS.NOTION_TOKEN)),
    ).toBe(false);

    expect(runSaasTokenRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
