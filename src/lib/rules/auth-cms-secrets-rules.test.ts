import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import { parseSecureFlowConfig, resolveAuthCmsSecretRuleOptions } from "@/lib/scanner/gate-config";
import { AUTH_CMS_SECRET_RULE_IDS, runAuthCmsSecretRules } from "./auth-cms-secrets-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Auth Provider & CMS Secret Rules (#3071)", () => {
  it("flags secret-scoped tokens for all 6 providers with scope explanation, remediation, and masked values", () => {
    const clerkSec = "sk_live_clerk_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ";
    const cognitoSec = "c0gN1t0AppClientSecret9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC";
    const keycloakSec = "kc-9f8e7d6c-5b4a-3210-fedc-ba9876543210";
    const cfpatSec = "CFPAT-9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o";
    const sanitySec =
      "sk9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3";
    const strapiSec = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b";

    const fixtures = [
      {
        provider: "Clerk",
        ruleId: AUTH_CMS_SECRET_RULE_IDS.CLERK_SECRET_KEY,
        filename: "auth-cms-clerk.vulnerable.env",
        secret: clerkSec,
      },
      {
        provider: "AWS Cognito",
        ruleId: AUTH_CMS_SECRET_RULE_IDS.COGNITO_CLIENT_SECRET,
        filename: "auth-cms-cognito.vulnerable.ts",
        secret: cognitoSec,
      },
      {
        provider: "Keycloak",
        ruleId: AUTH_CMS_SECRET_RULE_IDS.KEYCLOAK_CLIENT_SECRET,
        filename: "auth-cms-keycloak.vulnerable.json",
        secret: keycloakSec,
      },
      {
        provider: "Contentful",
        ruleId: AUTH_CMS_SECRET_RULE_IDS.CONTENTFUL_MANAGEMENT_TOKEN,
        filename: "auth-cms-contentful.vulnerable.ts",
        secret: cfpatSec,
      },
      {
        provider: "Sanity",
        ruleId: AUTH_CMS_SECRET_RULE_IDS.SANITY_TOKEN,
        filename: "auth-cms-sanity.vulnerable.ts",
        secret: sanitySec,
      },
      {
        provider: "Strapi",
        ruleId: AUTH_CMS_SECRET_RULE_IDS.STRAPI_API_TOKEN,
        filename: "auth-cms-strapi.vulnerable.env",
        secret: strapiSec,
      },
    ];

    for (const fx of fixtures) {
      const content = readFixture(fx.filename);
      const findings = runAuthCmsSecretRules([
        { filename: fx.filename, patch: toAddedPatch(content) },
      ]);
      expect(findings.length, `Expected finding for ${fx.provider}`).toBeGreaterThanOrEqual(1);
      const f = findings[0]!;
      expect(f.matchedSignatures).toContain(fx.ruleId);
      expect(f.description.toLowerCase()).toContain(fx.provider.toLowerCase());
      // Scope explanation & remediation present
      expect(f.description).toMatch(/unlike|management|confidential|write|privileged/i);
      expect(f.remediation?.length).toBeGreaterThan(20);
      // Values masked everywhere
      expect(f.codeSnippet).not.toContain(fx.secret);
      expect(f.description).not.toContain(fx.secret);
    }
  });

  it("ignores publishable, public, and delivery-only keys in negative fixtures across all 6 providers", () => {
    const safeFixtures = [
      "auth-cms-clerk.safe.env",
      "auth-cms-cognito.safe.ts",
      "auth-cms-keycloak.safe.json",
      "auth-cms-contentful.safe.ts",
      "auth-cms-sanity.safe.ts",
      "auth-cms-strapi.safe.env",
    ];

    const files = safeFixtures.map((filename) => ({
      filename,
      patch: toAddedPatch(readFixture(filename)),
    }));
    expect(runAuthCmsSecretRules(files)).toEqual([]);

    // Explicit delivery-only / publishable keys must not trigger
    const publishableLines = runAuthCmsSecretRules([
      {
        filename: ".env",
        patch: toAddedPatch(
          [
            "NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=pk_live_Y2xlcmsuZGV2LmFjY291bnQ=",
            "COGNITO_USER_POOL_ID=us-east-1_AbCdEf123",
            "COGNITO_CLIENT_ID=7p9k2m4q6s8u0w2y4a6c8e0g2i",
            "KEYCLOAK_CLIENT_ID=public-web-client",
            "CONTENTFUL_DELIVERY_TOKEN=cda_live_delivery_9Q7wR5tY3uI1oP8aS6dF4gH2jK",
            "SANITY_PROJECT_ID=xyz98765",
            "STRAPI_DELIVERY_TOKEN=public_delivery_key_998877665544332211",
          ].join("\n"),
        ),
      },
    ]);
    expect(publishableLines).toEqual([]);
  });

  it("masks all 6 auth & CMS token formats in maskFindingText and scrubCredentials", () => {
    const samples = [
      "CLERK_SECRET_KEY=sk_live_clerk_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ",
      "COGNITO_CLIENT_SECRET=c0gN1t0AppClientSecret9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC",
      "KEYCLOAK_CLIENT_SECRET=kc-9f8e7d6c-5b4a-3210-fedc-ba9876543210",
      "accessToken: CFPAT-9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o",
      "token: sk9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3",
      "STRAPI_API_TOKEN=9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b",
    ];

    for (const line of samples) {
      const secretVal = line.split(/[:=]\s*/).pop()!;
      const masked = maskFindingText(line);
      expect(masked).toContain(REDACTION_PLACEHOLDER);
      expect(masked).not.toContain(secretVal);

      const scrubbed = scrubCredentials(line);
      expect(scrubbed).not.toContain(secretVal);
    }
  });

  it("supports disable controls, `.secureflow.json` options, and zero false positives on safe corpus", () => {
    const clerkFile = {
      filename: ".env",
      patch: toAddedPatch("CLERK_SECRET_KEY=sk_live_clerk_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ"),
    };

    expect(runAuthCmsSecretRules([clerkFile], { enabled: false })).toEqual([]);
    expect(
      runAuthCmsSecretRules([clerkFile], {
        disabledRules: [AUTH_CMS_SECRET_RULE_IDS.CLERK_SECRET_KEY],
      }),
    ).toEqual([]);

    expect(
      resolveAuthCmsSecretRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ authCmsSecretRulesEnabled: false })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveAuthCmsSecretRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ rules: { authCmsSecrets: false } })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveAuthCmsSecretRuleOptions(
        parseSecureFlowConfig(
          JSON.stringify({
            rules: { disabledRules: [AUTH_CMS_SECRET_RULE_IDS.STRAPI_API_TOKEN] },
          }),
        ),
      ).disabledRules,
    ).toContain(AUTH_CMS_SECRET_RULE_IDS.STRAPI_API_TOKEN);

    expect(runAuthCmsSecretRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
