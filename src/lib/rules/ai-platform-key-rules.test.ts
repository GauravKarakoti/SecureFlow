import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { scrubCredentials } from "@/lib/redaction";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { parseSecureFlowConfig, resolveAiPlatformKeyRuleOptions } from "@/lib/scanner/gate-config";
import { AI_PLATFORM_KEY_RULE_IDS, runAiPlatformKeyRules } from "./ai-platform-key-rules";
import { inspectNotebooks } from "./notebook-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("AI Platform API Key & Token Rules (#2993)", () => {
  it("flags all 6 AI platforms by prefix or key-name/SDK context, names the platform, notes spend risk, and masks values", () => {
    const hfToken = ["hf", "AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRr1234"].join("_");
    const cohereKey = "cohereProdSecretValue99887766554433";
    const replicateToken = ["r8", "ReplicateSecretToken9988776655443322"].join("_");
    const mistralKey = "mistralProdSecretValue99887766554433";
    const pplxKey = ["pplx", "PerplexitySecretToken99887766554433"].join("-");
    const elevenLabsKey = "el_prod_secret_key_9988776655443322";
    const elevenLabsSk = ["sk", "0123456789abcdef0123456789abcdef0123456789"].join("_");

    const cases = [
      {
        ruleId: AI_PLATFORM_KEY_RULE_IDS.HUGGINGFACE_TOKEN,
        platform: "Hugging Face",
        secret: hfToken,
        line: `client = InferenceClient(token="${hfToken}")`,
      },
      {
        ruleId: AI_PLATFORM_KEY_RULE_IDS.COHERE_KEY,
        platform: "Cohere",
        secret: cohereKey,
        line: `co = cohere.Client("${cohereKey}")`,
      },
      {
        ruleId: AI_PLATFORM_KEY_RULE_IDS.REPLICATE_TOKEN,
        platform: "Replicate",
        secret: replicateToken,
        line: `REPLICATE_API_TOKEN = "${replicateToken}"`,
      },
      {
        ruleId: AI_PLATFORM_KEY_RULE_IDS.MISTRAL_KEY,
        platform: "Mistral",
        secret: mistralKey,
        line: `client = Mistral(api_key="${mistralKey}")`,
      },
      {
        ruleId: AI_PLATFORM_KEY_RULE_IDS.PERPLEXITY_KEY,
        platform: "Perplexity",
        secret: pplxKey,
        line: `headers = {"Authorization": "Bearer ${pplxKey}"}`,
      },
      {
        ruleId: AI_PLATFORM_KEY_RULE_IDS.ELEVENLABS_KEY,
        platform: "ElevenLabs",
        secret: elevenLabsKey,
        line: `ELEVENLABS_API_KEY = "${elevenLabsKey}"`,
      },
      {
        ruleId: AI_PLATFORM_KEY_RULE_IDS.ELEVENLABS_KEY,
        platform: "ElevenLabs",
        secret: elevenLabsSk,
        line: `const client = new ElevenLabsClient({ apiKey: "${elevenLabsSk}" });`,
      },
    ];

    for (const c of cases) {
      const findings = runAiPlatformKeyRules([
        { filename: "scripts/generate.py", patch: `+${c.line}` },
      ]);
      expect(findings, c.platform).toHaveLength(1);
      expect(findings[0]!.matchedSignatures).toContain(c.ruleId);
      expect(findings[0]!.description).toContain(c.platform);
      expect(findings[0]!.remediation?.toLowerCase()).toContain("spend risk");
      expect(findings[0]!.remediation?.toLowerCase()).toContain("large bills");
      expect(JSON.stringify(findings[0])).not.toContain(c.secret);

      // Verify secret-masking and logger redaction cover the key format
      const masked = maskFindingText(c.line);
      expect(masked, c.platform).not.toContain(c.secret);
      expect(masked, c.platform).toContain(REDACTION_PLACEHOLDER);
    }

    expect(scrubCredentials(`err=${replicateToken} and ${pplxKey}`)).not.toContain(replicateToken);
    expect(scrubCredentials(`err=${replicateToken} and ${pplxKey}`)).not.toContain(pplxKey);
  });

  it("flags all 6 platforms in vulnerable disk fixture and ignores negative fixture", () => {
    const vuln = readFixture("ai-platform-keys.vulnerable.py");
    const safe = readFixture("ai-platform-keys.safe.py");

    const vulnFindings = runAiPlatformKeyRules([
      { filename: "notebooks/demo.py", patch: toAddedPatch(vuln) },
    ]);
    const ruleIds = new Set(vulnFindings.flatMap((f) => f.matchedSignatures ?? []));
    for (const id of Object.values(AI_PLATFORM_KEY_RULE_IDS)) {
      expect(ruleIds.has(id), `Expected ${id} in vulnerable fixture`).toBe(true);
    }

    expect(
      runAiPlatformKeyRules([{ filename: "notebooks/safe_demo.py", patch: toAddedPatch(safe) }]),
    ).toEqual([]);
  });

  it("never flags env variable names alone without literal credential values", () => {
    const envNamesOnly = [
      "HF_TOKEN=",
      "COHERE_API_KEY=",
      "REPLICATE_API_TOKEN=",
      "MISTRAL_API_KEY",
      "PERPLEXITY_API_KEY:",
      "ELEVENLABS_API_KEY = process.env.ELEVENLABS_API_KEY",
      'const k = os.getenv("PERPLEXITY_API_KEY")',
      "# Remember to configure MISTRAL_API_KEY and COHERE_API_KEY in CI",
    ].join("\n");

    expect(
      runAiPlatformKeyRules([{ filename: ".env.example", patch: toAddedPatch(envNamesOnly) }]),
    ).toEqual([]);
  });

  it("detects AI platform keys pasted into Jupyter notebook cells and outputs", () => {
    const replicateToken = ["r8", "NotebookCellReplicateSecret99887766"].join("_");
    const notebookJson = JSON.stringify({
      nbformat: 4,
      nbformat_minor: 5,
      metadata: {},
      cells: [
        {
          cell_type: "code",
          metadata: {},
          source: [`os.environ["REPLICATE_API_TOKEN"] = "${replicateToken}"\n`],
          outputs: [],
        },
      ],
    });

    const nbResult = inspectNotebooks([
      { filename: "notebooks/ai.ipynb", patch: "", content: notebookJson },
    ]);
    expect(nbResult.findings).toHaveLength(1);
    expect(JSON.stringify(nbResult.findings)).not.toContain(replicateToken);
  });

  it("supports disable configuration and produces zero false positives across safe corpus", () => {
    const cfg = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          disabledRules: [AI_PLATFORM_KEY_RULE_IDS.MISTRAL_KEY],
        },
      }),
    );
    expect(resolveAiPlatformKeyRuleOptions(cfg)).toEqual({
      enabled: true,
      disabledRules: [AI_PLATFORM_KEY_RULE_IDS.MISTRAL_KEY],
    });

    const vuln = readFixture("ai-platform-keys.vulnerable.py");
    expect(
      runAiPlatformKeyRules([{ filename: "demo.py", patch: toAddedPatch(vuln) }], {
        enabled: false,
      }),
    ).toEqual([]);
    expect(
      runAiPlatformKeyRules([{ filename: "demo.py", patch: toAddedPatch(vuln) }], {
        disabledRules: [AI_PLATFORM_KEY_RULE_IDS.COHERE_KEY],
      }).some((f) => f.matchedSignatures?.includes(AI_PLATFORM_KEY_RULE_IDS.COHERE_KEY)),
    ).toBe(false);

    expect(runAiPlatformKeyRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
