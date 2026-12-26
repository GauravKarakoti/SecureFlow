import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import {
  parseSecureFlowConfig,
  resolveFrameworkConfigRuleOptions,
} from "@/lib/scanner/gate-config";
import { FRAMEWORK_CONFIG_RULE_IDS, runFrameworkConfigRules } from "./framework-config-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Framework Configuration File Credential Rules (#3065)", () => {
  it("detects literal passwords and keys in web.config with property paths, user-secrets remediation, and masking", () => {
    const sqlPwd = "WebConfigSqlSecret9Q7wR5t";
    const valKey = "9A8B7C6D5E4F3A2B1C0D9E8F7A6B5C4D3E2F1A0B9C8D7E6F";
    const decKey = "1A2B3C4D5E6F7A8B9C0D1E2F3A4B5C6D7E8F9A0B1C2D3E4F";

    const findings = runFrameworkConfigRules([
      {
        filename: "web.config",
        patch: toAddedPatch(readFixture("fw-config-web.vulnerable.config")),
      },
    ]);

    expect(findings).toHaveLength(3);
    expect(
      findings.every((f) => f.matchedSignatures?.includes(FRAMEWORK_CONFIG_RULE_IDS.WEB_CONFIG)),
    ).toBe(true);
    expect(findings[0]!.description).toContain("connectionStrings.PrimaryDb.connectionString");
    expect(findings[1]!.description).toContain("machineKey.validationKey");
    expect(findings[2]!.description).toContain("machineKey.decryptionKey");
    expect(findings[1]!.severity).toBe("CRITICAL");
    expect(findings[0]!.remediation).toContain("dotnet user-secrets");

    for (const f of findings) {
      for (const secret of [sqlPwd, valKey, decKey]) {
        expect(f.codeSnippet).not.toContain(secret);
        expect(f.description).not.toContain(secret);
      }
    }

    expect(
      runFrameworkConfigRules([
        {
          filename: "web.config",
          patch: toAddedPatch(readFixture("fw-config-web.safe.config")),
        },
      ]),
    ).toEqual([]);
  });

  it("detects connection strings & signing secrets in appsettings.json while skipping safe env refs", () => {
    const pgPwd = "AppSettingsPgSecret9Q7wR5t";
    const jwtSecret = "jwt-signing-secret-9Q7wR5tY3uI1oP8aS6dF4gH2jK";

    const findings = runFrameworkConfigRules([
      {
        filename: "appsettings.Production.json",
        patch: toAddedPatch(readFixture("fw-config-appsettings.vulnerable.json")),
      },
    ]);

    expect(findings).toHaveLength(2);
    expect(
      findings.every((f) => f.matchedSignatures?.includes(FRAMEWORK_CONFIG_RULE_IDS.APPSETTINGS)),
    ).toBe(true);
    expect(findings[0]!.description).toContain("ConnectionStrings.DefaultConnection (Password)");
    expect(findings[1]!.description).toContain("Jwt.SigningKey");
    expect(findings[1]!.severity).toBe("CRITICAL");
    expect(findings[0]!.remediation).toContain("dotnet user-secrets");

    for (const f of findings) {
      expect(f.codeSnippet).not.toContain(pgPwd);
      expect(f.codeSnippet).not.toContain(jwtSecret);
      expect(f.description).not.toContain(pgPwd);
      expect(f.description).not.toContain(jwtSecret);
    }

    expect(
      runFrameworkConfigRules([
        {
          filename: "appsettings.json",
          patch: toAddedPatch(readFixture("fw-config-appsettings.safe.json")),
        },
      ]),
    ).toEqual([]);
  });

  it("detects hardcoded passwords & secrets in application.properties and application.yml while ignoring ${...} env placeholders", () => {
    const propsPwd = "SpringPropsDbSecret9Q7wR5t";
    const propsJwt = "spring-props-jwt-secret-9Q7wR5tY3uI1oP8a";
    const propsFindings = runFrameworkConfigRules([
      {
        filename: "src/main/resources/application.properties",
        patch: toAddedPatch(readFixture("fw-config-application-props.vulnerable.properties")),
      },
    ]);
    expect(propsFindings).toHaveLength(2);
    expect(propsFindings[0]!.description).toContain("spring.datasource.password");
    expect(propsFindings[1]!.description).toContain("jwt.secret");
    expect(propsFindings[0]!.remediation).toContain("externalised");
    for (const f of propsFindings) {
      expect(f.codeSnippet).not.toContain(propsPwd);
      expect(f.codeSnippet).not.toContain(propsJwt);
    }

    const yamlPwd = "SpringYamlDbSecret9Q7wR5t";
    const yamlSecret = "YamlOAuthClientSecret9Q7wR5tY3uI1oP";
    const yamlFindings = runFrameworkConfigRules([
      {
        filename: "src/main/resources/application-prod.yml",
        patch: toAddedPatch(readFixture("fw-config-application-yaml.vulnerable.yml")),
      },
    ]);
    expect(yamlFindings).toHaveLength(2);
    expect(yamlFindings[0]!.description).toContain("spring.datasource.password");
    expect(yamlFindings[1]!.description).toContain(
      "spring.security.oauth2.client.registration.github.client-secret",
    );
    for (const f of yamlFindings) {
      expect(f.codeSnippet).not.toContain(yamlPwd);
      expect(f.codeSnippet).not.toContain(yamlSecret);
    }

    expect(
      runFrameworkConfigRules([
        {
          filename: "src/main/resources/application.properties",
          patch: toAddedPatch(readFixture("fw-config-application-props.safe.properties")),
        },
        {
          filename: "src/main/resources/application.yml",
          patch: toAddedPatch(readFixture("fw-config-application-yaml.safe.yml")),
        },
      ]),
    ).toEqual([]);
  });

  it("masks credentials in maskFindingText and respects disable controls and safe corpus", () => {
    const maskedAdo = maskFindingText(
      'connectionString="Server=db;User Id=app;Password=WebConfigSqlSecret9Q7wR5t;"',
    );
    expect(maskedAdo).toContain(REDACTION_PLACEHOLDER);
    expect(maskedAdo).not.toContain("WebConfigSqlSecret9Q7wR5t");

    const maskedSpring = maskFindingText("spring.datasource.password=SpringPropsDbSecret9Q7wR5t");
    expect(maskedSpring).toContain(REDACTION_PLACEHOLDER);
    expect(maskedSpring).not.toContain("SpringPropsDbSecret9Q7wR5t");

    const propsFile = {
      filename: "application.properties",
      patch: toAddedPatch(readFixture("fw-config-application-props.vulnerable.properties")),
    };
    expect(runFrameworkConfigRules([propsFile], { enabled: false })).toEqual([]);
    expect(
      runFrameworkConfigRules([propsFile], {
        disabledRules: [FRAMEWORK_CONFIG_RULE_IDS.SPRING_PROPERTIES],
      }),
    ).toEqual([]);

    expect(
      resolveFrameworkConfigRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ frameworkConfigRulesEnabled: false })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveFrameworkConfigRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ rules: { frameworkConfig: false } })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveFrameworkConfigRuleOptions(
        parseSecureFlowConfig(
          JSON.stringify({
            rules: { disabledRules: [FRAMEWORK_CONFIG_RULE_IDS.WEB_CONFIG] },
          }),
        ),
      ).disabledRules,
    ).toContain(FRAMEWORK_CONFIG_RULE_IDS.WEB_CONFIG);

    expect(runFrameworkConfigRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
