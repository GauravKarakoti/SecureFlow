import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import { parseSecureFlowConfig, resolveBrokerSearchRuleOptions } from "@/lib/scanner/gate-config";
import { BROKER_SEARCH_RULE_IDS, runBrokerSearchRules } from "./broker-search-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Message Broker & Search Engine Credential Rules (#3070)", () => {
  it("flags amqp and amqps URLs with embedded credentials and masks passwords", () => {
    const amqpsPwd = "RabbitMQProdSecret9Q7wR5t";
    const amqpPwd = "CeleryQueueSecret8P2mN4";
    const amqpContent = readFixture("broker-amqp.vulnerable.env");

    const findings = runBrokerSearchRules([
      { filename: "broker-amqp.vulnerable.env", patch: toAddedPatch(amqpContent) },
    ]);

    expect(findings).toHaveLength(2);
    expect(
      findings.every((f) => f.matchedSignatures?.includes(BROKER_SEARCH_RULE_IDS.AMQP_CREDENTIALS)),
    ).toBe(true);
    expect(findings.every((f) => f.severity === "HIGH")).toBe(true);
    for (const f of findings) {
      expect(f.codeSnippet).not.toContain(amqpsPwd);
      expect(f.codeSnippet).not.toContain(amqpPwd);
      expect(f.description).not.toContain(amqpsPwd);
      expect(f.description).not.toContain(amqpPwd);
    }

    // URL without password or with placeholder must not trigger
    const safeFindings = runBrokerSearchRules([
      {
        filename: "broker-amqp.safe.env",
        patch: toAddedPatch(readFixture("broker-amqp.safe.env")),
      },
    ]);
    expect(safeFindings).toEqual([]);
  });

  it("detects NATS .creds files, NKey seeds, and NATS URL credentials while skipping safe NATS configs", () => {
    const natsSeed = "SUAELX7M5Q2R3T4V6W7Y2Z3A5C7E2G4I6K7M2O3Q4S5U6W7Y2Z3A5C7E2G";
    const credsContent = readFixture("broker-nats.vulnerable.creds");

    const credsFindings = runBrokerSearchRules([
      { filename: "broker-nats.vulnerable.creds", patch: toAddedPatch(credsContent) },
    ]);
    expect(credsFindings.length).toBeGreaterThanOrEqual(2);
    expect(
      credsFindings.every((f) =>
        f.matchedSignatures?.includes(BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS),
      ),
    ).toBe(true);
    for (const f of credsFindings) {
      expect(f.codeSnippet).not.toContain(natsSeed);
      expect(f.description).not.toContain(natsSeed);
    }

    const urlFindings = runBrokerSearchRules([
      {
        filename: "src/events/nats.ts",
        patch: toAddedPatch(
          'const nc = await connect({ servers: "nats://svc:NatsBrokerPwd9Q7wR5t@nats.internal:4222" });',
        ),
      },
    ]);
    expect(urlFindings).toHaveLength(1);
    expect(urlFindings[0]!.codeSnippet).not.toContain("NatsBrokerPwd9Q7wR5t");

    const safeFindings = runBrokerSearchRules([
      {
        filename: "broker-nats.safe.env",
        patch: toAddedPatch(readFixture("broker-nats.safe.env")),
      },
    ]);
    expect(safeFindings).toEqual([]);
  });

  it("distinguishes master/admin keys (HIGH) from search-only keys (LOW) for Meilisearch and Typesense", () => {
    const meiliMaster = "ms_master_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC";
    const meiliSearch = "ms_search_only_7P5kM3qW1eR8tY6uI4oA2sD9f";
    const typesenseAdmin = "ts_admin_live_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ";
    const typesenseSearch = "ts_search_only_7P5kM3qW1eR8tY6uI4oA2sD";

    const meiliFindings = runBrokerSearchRules([
      {
        filename: "search-meilisearch.vulnerable.ts",
        patch: toAddedPatch(readFixture("search-meilisearch.vulnerable.ts")),
      },
    ]);
    expect(meiliFindings).toHaveLength(2);
    const meiliAdminFinding = meiliFindings.find((f) => f.lineStart === 5);
    const meiliSearchFinding = meiliFindings.find((f) => f.lineStart === 10);
    expect(meiliAdminFinding?.severity).toBe("HIGH");
    expect(meiliSearchFinding?.severity).toBe("LOW");
    expect(meiliAdminFinding?.codeSnippet).not.toContain(meiliMaster);
    expect(meiliSearchFinding?.codeSnippet).not.toContain(meiliSearch);

    const typesenseFindings = runBrokerSearchRules([
      {
        filename: "search-typesense.vulnerable.ts",
        patch: toAddedPatch(readFixture("search-typesense.vulnerable.ts")),
      },
    ]);
    expect(typesenseFindings).toHaveLength(2);
    const tsAdminFinding = typesenseFindings.find((f) => f.lineStart === 5);
    const tsSearchFinding = typesenseFindings.find((f) => f.lineStart === 10);
    expect(tsAdminFinding?.severity).toBe("HIGH");
    expect(tsSearchFinding?.severity).toBe("LOW");
    expect(tsAdminFinding?.codeSnippet).not.toContain(typesenseAdmin);
    expect(tsSearchFinding?.codeSnippet).not.toContain(typesenseSearch);

    // Safe negative fixtures for both search engines
    expect(
      runBrokerSearchRules([
        {
          filename: "search-meilisearch.safe.ts",
          patch: toAddedPatch(readFixture("search-meilisearch.safe.ts")),
        },
        {
          filename: "search-typesense.safe.ts",
          patch: toAddedPatch(readFixture("search-typesense.safe.ts")),
        },
      ]),
    ).toEqual([]);
  });

  it("masks broker URLs/NKeys/keys in maskFindingText & scrubCredentials and supports disable controls", () => {
    const amqpLine = "AMQP_URL=amqps://worker:BrokerPwd9Q7wR5t@mq.internal:5671/prod";
    const maskedUrl = maskFindingText(amqpLine);
    expect(maskedUrl).toContain(REDACTION_PLACEHOLDER);
    expect(maskedUrl).not.toContain("BrokerPwd9Q7wR5t");

    const natsSeedLine = "NKEY_SEED=SUAELX7M5Q2R3T4V6W7Y2Z3A5C7E2G4I6K7M2O3Q4S5U6W7Y2Z3A5C7E2G";
    expect(maskFindingText(natsSeedLine)).not.toContain("SUAELX7M5Q2R3T4V6W7Y2Z3A5C7E2G");
    expect(scrubCredentials(natsSeedLine)).not.toContain("SUAELX7M5Q2R3T4V6W7Y2Z3A5C7E2G");
    expect(scrubCredentials(amqpLine)).not.toContain("BrokerPwd9Q7wR5t");

    expect(
      runBrokerSearchRules([{ filename: ".env", patch: toAddedPatch(amqpLine) }], {
        enabled: false,
      }),
    ).toEqual([]);
    expect(
      runBrokerSearchRules([{ filename: ".env", patch: toAddedPatch(amqpLine) }], {
        disabledRules: [BROKER_SEARCH_RULE_IDS.AMQP_CREDENTIALS],
      }),
    ).toEqual([]);

    expect(
      resolveBrokerSearchRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ brokerSearchRulesEnabled: false })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveBrokerSearchRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ rules: { brokerSearch: false } })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveBrokerSearchRuleOptions(
        parseSecureFlowConfig(
          JSON.stringify({
            rules: { disabledRules: [BROKER_SEARCH_RULE_IDS.MEILISEARCH_KEY] },
          }),
        ),
      ).disabledRules,
    ).toContain(BROKER_SEARCH_RULE_IDS.MEILISEARCH_KEY);

    expect(runBrokerSearchRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
