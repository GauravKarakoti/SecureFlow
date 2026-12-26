import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import {
  parseSecureFlowConfig,
  resolveFrameworkSecretRuleOptions,
} from "@/lib/scanner/gate-config";
import { FRAMEWORK_SECRET_RULE_IDS, runFrameworkSecretRules } from "./framework-secrets-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Application Framework Session & Encryption Secret Rules (#3066)", () => {
  it("detects hardcoded Django, Rails, Laravel, and WordPress secrets with rotation impact notes and masked values", () => {
    const djangoSecret = "django-insecure-9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o";
    const railsSecretBase = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b";
    const railsMasterKey = "7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e";
    const laravelKey = "base64:9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1e=";
    const wpAuthKey = "9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o";
    const wpAuthSalt = "7P5kM3qW1eR8tY6uI4oA2sD9fG1hJ3kL5mN7pQ9rS1tV3wX5zA";

    const fixtures = [
      {
        framework: "Django",
        ruleId: FRAMEWORK_SECRET_RULE_IDS.DJANGO_SECRET_KEY,
        filename: "project/settings.py",
        content: readFixture("framework-django.vulnerable.py"),
        expectedCount: 1,
        secrets: [djangoSecret],
      },
      {
        framework: "Rails",
        ruleId: FRAMEWORK_SECRET_RULE_IDS.RAILS_SECRET,
        filename: "config/secrets.yml",
        content: readFixture("framework-rails-secrets.vulnerable.yml"),
        expectedCount: 1,
        secrets: [railsSecretBase],
      },
      {
        framework: "Rails",
        ruleId: FRAMEWORK_SECRET_RULE_IDS.RAILS_SECRET,
        filename: "config/master.key",
        content: railsMasterKey,
        expectedCount: 1,
        secrets: [railsMasterKey],
      },
      {
        framework: "Laravel",
        ruleId: FRAMEWORK_SECRET_RULE_IDS.LARAVEL_APP_KEY,
        filename: ".env",
        content: readFixture("framework-laravel.vulnerable.env"),
        expectedCount: 1,
        secrets: [laravelKey],
      },
      {
        framework: "WordPress",
        ruleId: FRAMEWORK_SECRET_RULE_IDS.WORDPRESS_SALTS,
        filename: "wp-config.php",
        content: readFixture("framework-wordpress-wp-config.vulnerable.php"),
        expectedCount: 2,
        secrets: [wpAuthKey, wpAuthSalt],
      },
    ];

    for (const fx of fixtures) {
      const findings = runFrameworkSecretRules([
        { filename: fx.filename, patch: toAddedPatch(fx.content) },
      ]);
      expect(findings, `Expected finding for ${fx.framework}`).toHaveLength(fx.expectedCount);
      for (const f of findings) {
        expect(f.matchedSignatures).toContain(fx.ruleId);
        expect(f.description.toLowerCase()).toContain("rotation impact");
        expect(f.description.toLowerCase()).toMatch(/session|cookie|decrypt|credentials/);
        expect(f.remediation?.toLowerCase()).toContain("rotation impact");
        for (const s of fx.secrets) {
          expect(f.codeSnippet).not.toContain(s);
          expect(f.description).not.toContain(s);
        }
      }
    }
  });

  it("ignores environment lookups, documented placeholder values, and safe negative fixtures", () => {
    const safeFindings = runFrameworkSecretRules([
      {
        filename: "project/settings.py",
        patch: toAddedPatch(readFixture("framework-django.safe.py")),
      },
      {
        filename: "config/secrets.yml",
        patch: toAddedPatch(readFixture("framework-rails-secrets.safe.yml")),
      },
      {
        filename: ".env.production",
        patch: toAddedPatch(readFixture("framework-laravel.safe.env")),
      },
      {
        filename: "wp-config.php",
        patch: toAddedPatch(readFixture("framework-wordpress-wp-config.safe.php")),
      },
      {
        filename: "config/app.php",
        patch: toAddedPatch(
          [
            "<?php",
            "return [",
            "    'key' => env('APP_KEY'),",
            "    'fallback' => 'SomeRandomString',",
            "];",
          ].join("\n"),
        ),
      },
      {
        filename: "wp-config-sample.php",
        patch: toAddedPatch(
          "define( 'AUTH_KEY', 'non_sample_string_that_is_in_sample_file_12345' );",
        ),
      },
    ]);
    expect(safeFindings).toEqual([]);
  });

  it("masks Django, Rails, Laravel, and WordPress secrets in maskFindingText & scrubCredentials and supports disable controls", () => {
    const samples = [
      "DJANGO_SECRET_KEY=django-insecure-9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3q",
      "RAILS_MASTER_KEY=7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e",
      "APP_KEY=base64:9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1e=",
      "AUTH_SALT=7P5kM3qW1eR8tY6uI4oA2sD9fG1hJ3kL5mN7pQ9rS1tV3wX5zA",
    ];

    for (const line of samples) {
      const secretVal = line.split("=")[1]!;
      const masked = maskFindingText(line);
      expect(masked).toContain(REDACTION_PLACEHOLDER);
      expect(masked).not.toContain(secretVal);

      const scrubbed = scrubCredentials(line);
      expect(scrubbed).not.toContain(secretVal);
    }

    const larFile = {
      filename: ".env",
      patch: toAddedPatch("APP_KEY=base64:9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1e="),
    };
    expect(runFrameworkSecretRules([larFile], { enabled: false })).toEqual([]);
    expect(
      runFrameworkSecretRules([larFile], {
        disabledRules: [FRAMEWORK_SECRET_RULE_IDS.LARAVEL_APP_KEY],
      }),
    ).toEqual([]);

    expect(
      resolveFrameworkSecretRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ frameworkSecretRulesEnabled: false })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveFrameworkSecretRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ rules: { frameworkSecrets: false } })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveFrameworkSecretRuleOptions(
        parseSecureFlowConfig(
          JSON.stringify({
            rules: { disabledRules: [FRAMEWORK_SECRET_RULE_IDS.WORDPRESS_SALTS] },
          }),
        ),
      ).disabledRules,
    ).toContain(FRAMEWORK_SECRET_RULE_IDS.WORDPRESS_SALTS);

    expect(runFrameworkSecretRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
