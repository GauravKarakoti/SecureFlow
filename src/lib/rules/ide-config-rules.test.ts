import { describe, expect, it } from "vitest";
import { buildSafeCorpusFileChanges } from "./safe-corpus";
import {
  IDE_CONFIG_RULE_IDS,
  classifyIdeConfigFile,
  inspectIdeConfigs,
  parseVscodeJsonc,
  runIdeConfigSecurityRules,
} from "./ide-config-rules";

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("IDE Launch & Workspace Config Secret Scanner (#2997)", () => {
  it("classifies VS Code and JetBrains configuration files cleanly", () => {
    expect(classifyIdeConfigFile(".vscode/launch.json")).toBe("vscode-launch");
    expect(classifyIdeConfigFile("apps/web/.vscode/settings.json")).toBe("vscode-settings");
    expect(classifyIdeConfigFile(".idea/runConfigurations/ApiServer.xml")).toBe("idea-run-config");
    expect(classifyIdeConfigFile(".idea/workspace.xml")).toBe("idea-run-config");
    expect(classifyIdeConfigFile("src/config.json")).toBeNull();
  });

  it("parses JSON with comments and trailing commas in VS Code configs and detects env + args secrets with config name", () => {
    const stripeToken = ["sk", "live", "RealStripeSecret987654321"].join("_");
    const githubToken = ["ghp", "RealGitHubToken1234567890abcdef"].join("_");
    const launchJsonc = `{
      // Launch configurations for API server
      "version": "0.2.0",
      "configurations": [
        {
          /* Local API with hardcoded Stripe key */
          "name": "Launch API Server",
          "type": "node",
          "request": "launch",
          "env": {
            "NODE_ENV": "development",
            "STRIPE_API_KEY": "${stripeToken}",
          },
          "args": ["--api-token=${githubToken}"],
        },
      ],
    }`;

    expect(() => parseVscodeJsonc(launchJsonc)).not.toThrow();

    const findings = runIdeConfigSecurityRules([
      { filename: ".vscode/launch.json", patch: toAddedPatch(launchJsonc) },
    ]);

    expect(findings).toHaveLength(2);
    for (const f of findings) {
      expect(f.matchedSignatures).toContain(IDE_CONFIG_RULE_IDS.IDE_CONFIG_SECRET);
      expect(f.description).toContain("Launch API Server");
      expect(f.codeSnippet).toContain('config="Launch API Server"');
    }
    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain(stripeToken);
    expect(serialized).not.toContain(githubToken);
  });

  it("detects secrets inside .vscode/settings.json env blocks and reports the setting name", () => {
    const npmToken = ["npm", "RealPublishedToken998877665544"].join("_");
    const settingsJsonc = `{
      // Terminal env overrides
      "terminal.integrated.env.linux": {
        "NPM_TOKEN": "${npmToken}",
        "LOG_LEVEL": "debug",
      },
      "python.envFile": "\${workspaceFolder}/.env",
    }`;

    const findings = runIdeConfigSecurityRules([
      { filename: ".vscode/settings.json", patch: toAddedPatch(settingsJsonc) },
    ]);

    expect(findings).toHaveLength(1);
    expect(findings[0]!.description).toContain("terminal.integrated.env.linux");
    expect(JSON.stringify(findings[0])).not.toContain(npmToken);
  });

  it("detects secrets inside JetBrains .idea run configuration XML env and VM/program parameters", () => {
    const webhookSecret = ["whsec", "LiveIdeaWebhookSecret1234567"].join("_");
    const openaiToken = ["sk", "proj", "RealOpenAiKeyValue1234567890abcdef"].join("-");
    const ideaXml = `<component name="ProjectRunConfigurationManager">
  <configuration default="false" name="BillingService" type="Application">
    <option name="VM_PARAMETERS" value="-Ddb.password=Sup3rIdeaDbPwd99" />
    <option name="PROGRAM_PARAMETERS" value="--webhook-secret ${webhookSecret}" />
    <envs>
      <env name="API_SECRET_KEY" value="${openaiToken}" />
      <env name="PORT" value="8080" />
    </envs>
  </configuration>
</component>`;

    const findings = runIdeConfigSecurityRules([
      { filename: ".idea/runConfigurations/BillingService.xml", patch: toAddedPatch(ideaXml) },
    ]);

    expect(findings).toHaveLength(3);
    for (const f of findings) {
      expect(f.description).toContain("BillingService");
      expect(f.codeSnippet).toContain('config="BillingService"');
    }
    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain("Sup3rIdeaDbPwd99");
    expect(serialized).not.toContain(webhookSecret);
    expect(serialized).not.toContain(openaiToken);
  });

  it("never flags external envFile references or ${env:...} variable lookups without credential values", () => {
    const safeLaunch = `{
      // Safe configuration pointing to local .env
      "version": "0.2.0",
      "configurations": [
        {
          "name": "Safe Local Debug",
          "type": "node",
          "envFile": "\${workspaceFolder}/.env.local",
          "env": {
            "API_KEY": "\${env:API_KEY}",
            "SECRET_TOKEN": "\${input:secretToken}",
            "PORT": "3000"
          }
        }
      ]
    }`;

    const safeSettings = `{
      "python.envFile": "\${workspaceFolder}/.env",
      "terminal.integrated.env.osx": {
        "LOG_LEVEL": "info",
        "AUTH_TOKEN": "YOUR_TOKEN_PLACEHOLDER"
      }
    }`;

    const safeIdea = `<component name="ProjectRunConfigurationManager">
  <configuration name="SafeIdea" type="Application">
    <option name="ENV_FILES" value="$PROJECT_DIR$/.env" />
    <envs>
      <env name="DB_PASSWORD" value="$ENV{DB_PASSWORD}" />
      <env name="SPRING_PROFILES_ACTIVE" value="local" />
    </envs>
  </configuration>
</component>`;

    const result = inspectIdeConfigs([
      { filename: ".vscode/launch.json", patch: toAddedPatch(safeLaunch) },
      { filename: ".vscode/settings.json", patch: toAddedPatch(safeSettings) },
      { filename: ".idea/runConfigurations/SafeIdea.xml", patch: toAddedPatch(safeIdea) },
    ]);

    expect(result.findings).toEqual([]);
    expect(result.malformedFiles).toEqual([]);
  });

  it("skips malformed VS Code JSON and malformed Idea XML gracefully without crashing", () => {
    const brokenJson = `{ "version": "0.2.0", "configurations": [ { "name": "Broken" `;
    const brokenXml = `<component name="RunManager"><configuration name="Truncated">`;

    const result = inspectIdeConfigs([
      { filename: ".vscode/launch.json", patch: toAddedPatch(brokenJson) },
      { filename: ".vscode/settings.json", patch: toAddedPatch("not json at all {{{") },
      { filename: ".idea/runConfigurations/Broken.xml", patch: toAddedPatch(brokenXml) },
    ]);

    expect(result.findings).toEqual([]);
    expect(result.malformedFiles).toEqual([
      ".vscode/launch.json",
      ".vscode/settings.json",
      ".idea/runConfigurations/Broken.xml",
    ]);
  });

  it("respects disable options and produces zero false positives on safe corpus", () => {
    const githubToken = ["ghp", "RealGitHubToken1234567890abcdef"].join("_");
    const launch = `{ "configurations": [{ "name": "Dev", "env": { "TOKEN": "${githubToken}" } }] }`;
    expect(
      runIdeConfigSecurityRules(
        [{ filename: ".vscode/launch.json", patch: toAddedPatch(launch) }],
        {
          enabled: false,
        },
      ),
    ).toEqual([]);
    expect(
      runIdeConfigSecurityRules(
        [{ filename: ".vscode/launch.json", patch: toAddedPatch(launch) }],
        {
          disabledRules: [IDE_CONFIG_RULE_IDS.IDE_CONFIG_SECRET],
        },
      ),
    ).toEqual([]);
    expect(runIdeConfigSecurityRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
