import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import { parseSecureFlowConfig, resolveRegistryTokenRuleOptions } from "@/lib/scanner/gate-config";
import {
  REGISTRY_TOKEN_RULE_IDS,
  SUPPLY_CHAIN_CATEGORY,
  runRegistryTokenRules,
} from "./registry-token-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Package & Container Registry Publish Token Rules (#2992)", () => {
  it("detects prefixed tokens in source files for all 6 registries, tags as supply-chain, and masks secrets", () => {
    const pypiTok = [
      "pypi",
      "AgEIdGVzdC5weXBpLm9yZwIkMDAxMTIyMzMtNDQ1NS02Njc3LTg4OTktMDAxMTIyMzM0NDU1",
    ].join("-");
    const rubyTok = ["rubygems", "0123456789abcdef0123456789abcdef0123456789abcdef"].join("_");
    const nugetTok = ["oy2", "abcdefghijklmnopqrstuvwxyz0123456789abcdef"].join("");
    const cratesTok = ["cio", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"].join("");
    const dockerTok = ["dckr", "pat", "AbCdEfGhIjKlMnOpQrStUvWxYz0"].join("_");
    const packagistTok = ["packagist", "ProdTokenValue998877665544"].join("_");

    const cases = [
      {
        ruleId: REGISTRY_TOKEN_RULE_IDS.PYPI_TOKEN,
        registry: "PyPI",
        secret: pypiTok,
        line: `export const TWINE_PASS = "${pypiTok}";`,
      },
      {
        ruleId: REGISTRY_TOKEN_RULE_IDS.RUBYGEMS_KEY,
        registry: "RubyGems",
        secret: rubyTok,
        line: `GEM_KEY = "${rubyTok}"`,
      },
      {
        ruleId: REGISTRY_TOKEN_RULE_IDS.NUGET_KEY,
        registry: "NuGet",
        secret: nugetTok,
        line: `const key = "${nugetTok}";`,
      },
      {
        ruleId: REGISTRY_TOKEN_RULE_IDS.CRATES_IO_TOKEN,
        registry: "crates.io",
        secret: cratesTok,
        line: `let token = "${cratesTok}";`,
      },
      {
        ruleId: REGISTRY_TOKEN_RULE_IDS.DOCKER_HUB_TOKEN,
        registry: "Docker Hub",
        secret: dockerTok,
        line: `DOCKER_PAT="${dockerTok}"`,
      },
      {
        ruleId: REGISTRY_TOKEN_RULE_IDS.PACKAGIST_TOKEN,
        registry: "Packagist",
        secret: packagistTok,
        line: `const token = "${packagistTok}";`,
      },
    ];

    for (const c of cases) {
      const findings = runRegistryTokenRules([
        { filename: "scripts/publish.ts", patch: `+${c.line}` },
      ]);
      expect(findings, c.registry).toHaveLength(1);
      expect(findings[0]!.matchedSignatures).toContain(c.ruleId);
      expect(findings[0]!.category).toBe(SUPPLY_CHAIN_CATEGORY);
      expect(findings[0]!.description.toLowerCase()).toContain("supply-chain");
      expect(findings[0]!.description).toContain(c.registry);
      expect(JSON.stringify(findings[0])).not.toContain(c.secret);

      const redacted = maskFindingText(c.line);
      expect(redacted, c.registry).not.toContain(c.secret);
      expect(redacted, c.registry).toContain(REDACTION_PLACEHOLDER);
    }

    expect(
      scrubCredentials(`leak ${pypiTok} ${rubyTok} ${nugetTok} ${cratesTok} ${dockerTok}`),
    ).not.toContain(dockerTok);
  });

  it("detects registry tokens inside .pypirc, .gem/credentials, and NuGet.config files", () => {
    const pypircContent = [
      "[distutils]",
      "index-servers = pypi",
      "[pypi]",
      "username = __token__",
      "password = pypirc_raw_secret_token_9988776655",
    ].join("\n");

    const gemCredsContent = ["---", ":rubygems_api_key: gem_creds_secret_key_value_99887766"].join(
      "\n",
    );

    const nugetConfigContent = [
      '<?xml version="1.0" encoding="utf-8"?>',
      "<configuration>",
      "  <packageSourceCredentials>",
      "    <nuget.org>",
      '      <add key="Username" value="ci-publisher" />',
      '      <add key="ClearTextPassword" value="NuGetConfigRawSecret99887766" />',
      "    </nuget.org>",
      "  </packageSourceCredentials>",
      "</configuration>",
    ].join("\n");

    const findings = runRegistryTokenRules([
      { filename: ".pypirc", patch: toAddedPatch(pypircContent) },
      { filename: ".gem/credentials", patch: toAddedPatch(gemCredsContent) },
      { filename: "NuGet.config", patch: toAddedPatch(nugetConfigContent) },
    ]);

    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.category === SUPPLY_CHAIN_CATEGORY)).toBe(true);
    expect(findings.find((f) => f.fileLocation === ".pypirc")?.matchedSignatures).toContain(
      REGISTRY_TOKEN_RULE_IDS.PYPI_TOKEN,
    );
    expect(
      findings.find((f) => f.fileLocation === ".gem/credentials")?.matchedSignatures,
    ).toContain(REGISTRY_TOKEN_RULE_IDS.RUBYGEMS_KEY);
    expect(findings.find((f) => f.fileLocation === "NuGet.config")?.matchedSignatures).toContain(
      REGISTRY_TOKEN_RULE_IDS.NUGET_KEY,
    );

    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain("pypirc_raw_secret_token_9988776655");
    expect(serialized).not.toContain("gem_creds_secret_key_value_99887766");
    expect(serialized).not.toContain("NuGetConfigRawSecret99887766");
  });

  it("flags all 6 registries in vulnerable disk fixture and ignores placeholders in negative fixture and configs", () => {
    const vuln = readFixture("registry-tokens.vulnerable.env");
    const safe = readFixture("registry-tokens.safe.env");

    const vulnFindings = runRegistryTokenRules([
      { filename: ".env.deploy", patch: toAddedPatch(vuln) },
    ]);
    const ruleIds = new Set(vulnFindings.flatMap((f) => f.matchedSignatures ?? []));
    for (const id of Object.values(REGISTRY_TOKEN_RULE_IDS)) {
      expect(ruleIds.has(id), `Expected ${id} in vulnerable fixture`).toBe(true);
    }

    expect(
      runRegistryTokenRules([
        { filename: ".env.example", patch: toAddedPatch(safe) },
        {
          filename: ".pypirc",
          patch: toAddedPatch("[pypi]\nusername = __token__\npassword = <PYPI_TOKEN>\n"),
        },
        {
          filename: ".gem/credentials",
          patch: toAddedPatch(":rubygems_api_key: placeholder_gem_key\n"),
        },
        {
          filename: "NuGet.config",
          patch: toAddedPatch('<add key="ClearTextPassword" value="%NUGET_API_KEY%" />\n'),
        },
      ]),
    ).toEqual([]);
  });

  it("supports disable configuration and produces zero false positives across safe corpus", () => {
    const cfg = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          disabledRules: [REGISTRY_TOKEN_RULE_IDS.PACKAGIST_TOKEN],
        },
      }),
    );
    expect(resolveRegistryTokenRuleOptions(cfg)).toEqual({
      enabled: true,
      disabledRules: [REGISTRY_TOKEN_RULE_IDS.PACKAGIST_TOKEN],
    });

    const vuln = readFixture("registry-tokens.vulnerable.env");
    expect(
      runRegistryTokenRules([{ filename: ".env", patch: toAddedPatch(vuln) }], { enabled: false }),
    ).toEqual([]);
    expect(runRegistryTokenRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
