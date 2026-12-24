import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import { CRYPTO_EXCHANGE_RULE_IDS, runCryptoExchangeRules } from "./crypto-exchange-rules";
import { parseSecureFlowConfig, resolveCryptoExchangeRuleOptions } from "@/lib/scanner/gate-config";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Cryptocurrency Exchange API Credential Rules (#3072)", () => {
  it("flags Binance, Coinbase, and Kraken key+secret pairs as CRITICAL and masks every value", () => {
    const binanceKey = "bN7kP9mQ2rT4vX8zL1cD5fH3jW6yN0sA9eR4uG7iO2pK5mQ8wZ1xC3vB6nM9tY4q";
    const binanceSecret = "sR9tY4uI7oP2aS5dF8gH1jK4lZ7xC0vB3nM6qW9eR2tY5uI8oP1aS4dF7gH0jK3l";

    const coinbaseKey =
      "organizations/11111111-2222-3333-4444-555555555555/apiKeys/66666666-7777-8888-9999-aaaaaaaaaaaa";
    const coinbaseSecret = "cbAdvSecLive9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o";

    const krakenKey = "kRkN8pQ2mV5xZ9bC4fH7jL1nP3rT6vX8zA2cE4gI6kM8oQ0sU2wY4aC6eG";
    const krakenSecret =
      "KrAkEnPrIvAtE9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4oP2aS9dF7gH5jK3lZ1xC==";

    const binanceFindings = runCryptoExchangeRules([
      {
        filename: "bots/binance_trader.py",
        patch: toAddedPatch(
          [
            "from binance.spot import Spot",
            `api_key = "${binanceKey}"`,
            `api_secret = "${binanceSecret}"`,
            "client = Spot(api_key=api_key, api_secret=api_secret)",
          ].join("\n"),
        ),
      },
    ]);

    expect(binanceFindings).toHaveLength(2);
    expect(binanceFindings.every((f) => f.severity === "CRITICAL")).toBe(true);
    expect(
      binanceFindings.every((f) =>
        f.matchedSignatures?.includes(CRYPTO_EXCHANGE_RULE_IDS.BINANCE_CREDENTIALS),
      ),
    ).toBe(true);
    for (const f of binanceFindings) {
      expect(f.codeSnippet).not.toContain(binanceKey);
      expect(f.codeSnippet).not.toContain(binanceSecret);
      expect(f.description).not.toContain(binanceKey);
      expect(f.description).not.toContain(binanceSecret);
      expect(f.remediation?.toLowerCase()).toContain("ip allowlist");
      expect(f.remediation?.toLowerCase()).toContain("withdrawal");
    }

    const coinbaseFindings = runCryptoExchangeRules([
      {
        filename: "src/trading/coinbase.ts",
        patch: toAddedPatch(
          [
            'import { RESTClient } from "@coinbase/coinbase-sdk";',
            `const client = new RESTClient({ apiKey: "${coinbaseKey}", apiSecret: "${coinbaseSecret}" });`,
          ].join("\n"),
        ),
      },
    ]);

    expect(coinbaseFindings).toHaveLength(1);
    expect(coinbaseFindings[0]!.severity).toBe("CRITICAL");
    expect(coinbaseFindings[0]!.matchedSignatures).toContain(
      CRYPTO_EXCHANGE_RULE_IDS.COINBASE_CREDENTIALS,
    );
    expect(coinbaseFindings[0]!.codeSnippet).not.toContain(coinbaseKey);
    expect(coinbaseFindings[0]!.codeSnippet).not.toContain(coinbaseSecret);
    expect(coinbaseFindings[0]!.description).not.toContain(coinbaseKey);
    expect(coinbaseFindings[0]!.description).not.toContain(coinbaseSecret);
    expect(coinbaseFindings[0]!.remediation?.toLowerCase()).toContain("ip allowlist");
    expect(coinbaseFindings[0]!.remediation?.toLowerCase()).toContain("withdrawal");

    const krakenFindings = runCryptoExchangeRules([
      {
        filename: "scripts/kraken_rebalance.py",
        patch: toAddedPatch(
          [
            "import krakenex",
            `KRAKEN_API_KEY = "${krakenKey}"`,
            `KRAKEN_PRIVATE_KEY = "${krakenSecret}"`,
          ].join("\n"),
        ),
      },
    ]);

    expect(krakenFindings).toHaveLength(2);
    expect(krakenFindings.every((f) => f.severity === "CRITICAL")).toBe(true);
    expect(
      krakenFindings.every((f) =>
        f.matchedSignatures?.includes(CRYPTO_EXCHANGE_RULE_IDS.KRAKEN_CREDENTIALS),
      ),
    ).toBe(true);
    for (const f of krakenFindings) {
      expect(f.codeSnippet).not.toContain(krakenKey);
      expect(f.codeSnippet).not.toContain(krakenSecret);
      expect(f.description).not.toContain(krakenKey);
      expect(f.description).not.toContain(krakenSecret);
      expect(f.remediation?.toLowerCase()).toContain("ip allowlist");
      expect(f.remediation?.toLowerCase()).toContain("withdrawal");
    }
  });

  it("reports key-only matches at lower severity and elevates severity when key and secret appear together", () => {
    const binanceKey = "bN7kP9mQ2rT4vX8zL1cD5fH3jW6yN0sA9eR4uG7iO2pK5mQ8wZ1xC3vB6nM9tY4q";
    const coinbaseKey =
      "organizations/11111111-2222-3333-4444-555555555555/apiKeys/66666666-7777-8888-9999-aaaaaaaaaaaa";
    const krakenKey = "kRkN8pQ2mV5xZ9bC4fH7jL1nP3rT6vX8zA2cE4gI6kM8oQ0sU2wY4aC6eG";

    const binanceKeyOnly = runCryptoExchangeRules([
      { filename: ".env", patch: toAddedPatch(`BINANCE_API_KEY=${binanceKey}`) },
    ]);
    const coinbaseKeyOnly = runCryptoExchangeRules([
      { filename: "src/cb.ts", patch: toAddedPatch(`COINBASE_CDP_API_KEY_NAME="${coinbaseKey}"`) },
    ]);
    const krakenKeyOnly = runCryptoExchangeRules([
      { filename: ".env", patch: toAddedPatch(`KRAKEN_API_KEY=${krakenKey}`) },
    ]);

    expect(binanceKeyOnly).toHaveLength(1);
    expect(binanceKeyOnly[0]!.severity).toBe("MEDIUM");
    expect(binanceKeyOnly[0]!.codeSnippet).not.toContain(binanceKey);

    expect(coinbaseKeyOnly).toHaveLength(1);
    expect(coinbaseKeyOnly[0]!.severity).toBe("MEDIUM");
    expect(coinbaseKeyOnly[0]!.codeSnippet).not.toContain(coinbaseKey);

    expect(krakenKeyOnly).toHaveLength(1);
    expect(krakenKeyOnly[0]!.severity).toBe("MEDIUM");
    expect(krakenKeyOnly[0]!.codeSnippet).not.toContain(krakenKey);

    // Cross-exchange key + different exchange secret in same file must NOT trigger pair elevation
    const crossExchange = runCryptoExchangeRules([
      {
        filename: "multi_exchange.env",
        patch: toAddedPatch(
          [
            `BINANCE_API_KEY=${binanceKey}`,
            "COINBASE_API_SECRET=cbAdvSecLive9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o",
          ].join("\n"),
        ),
      },
    ]);
    const crossBinance = crossExchange.find((f) =>
      f.matchedSignatures?.includes(CRYPTO_EXCHANGE_RULE_IDS.BINANCE_CREDENTIALS),
    );
    const crossCoinbase = crossExchange.find((f) =>
      f.matchedSignatures?.includes(CRYPTO_EXCHANGE_RULE_IDS.COINBASE_CREDENTIALS),
    );
    expect(crossBinance?.severity).toBe("MEDIUM");
    expect(crossCoinbase?.severity).toBe("HIGH");
  });

  it("matches positive and negative fixtures on disk for all three exchanges", () => {
    const binanceVuln = readFixture("crypto-exchange-binance.vulnerable.env");
    const binanceSafe = readFixture("crypto-exchange-binance.safe.env");
    const coinbaseVuln = readFixture("crypto-exchange-coinbase.vulnerable.ts");
    const coinbaseSafe = readFixture("crypto-exchange-coinbase.safe.ts");
    const krakenVuln = readFixture("crypto-exchange-kraken.vulnerable.py");
    const krakenSafe = readFixture("crypto-exchange-kraken.safe.py");

    const vulnFindings = runCryptoExchangeRules([
      { filename: "crypto-exchange-binance.vulnerable.env", patch: toAddedPatch(binanceVuln) },
      { filename: "crypto-exchange-coinbase.vulnerable.ts", patch: toAddedPatch(coinbaseVuln) },
      { filename: "crypto-exchange-kraken.vulnerable.py", patch: toAddedPatch(krakenVuln) },
    ]);

    expect(
      vulnFindings.some((f) =>
        f.matchedSignatures?.includes(CRYPTO_EXCHANGE_RULE_IDS.BINANCE_CREDENTIALS),
      ),
    ).toBe(true);
    expect(
      vulnFindings.some((f) =>
        f.matchedSignatures?.includes(CRYPTO_EXCHANGE_RULE_IDS.COINBASE_CREDENTIALS),
      ),
    ).toBe(true);
    expect(
      vulnFindings.some((f) =>
        f.matchedSignatures?.includes(CRYPTO_EXCHANGE_RULE_IDS.KRAKEN_CREDENTIALS),
      ),
    ).toBe(true);
    expect(vulnFindings.every((f) => f.severity === "CRITICAL")).toBe(true);

    const safeFindings = runCryptoExchangeRules([
      { filename: "crypto-exchange-binance.safe.env", patch: toAddedPatch(binanceSafe) },
      { filename: "crypto-exchange-coinbase.safe.ts", patch: toAddedPatch(coinbaseSafe) },
      { filename: "crypto-exchange-kraken.safe.py", patch: toAddedPatch(krakenSafe) },
    ]);
    expect(safeFindings).toEqual([]);
  });

  it("masks exchange credentials in maskFindingText & scrubCredentials and ignores safe/disabled inputs", () => {
    const rawLine =
      "BINANCE_API_KEY=bN7kP9mQ2rT4vX8zL1cD5fH3jW6yN0sA9eR4uG7iO2pK5mQ8wZ1xC3vB6nM9tY4q";
    const maskedText = maskFindingText(rawLine);
    expect(maskedText).toContain(REDACTION_PLACEHOLDER);
    expect(maskedText).not.toContain("bN7kP9mQ2rT4vX8zL1cD5fH3jW6yN0sA9");

    const scrubbed = scrubCredentials(
      "COINBASE_CDP_PRIVATE_KEY=cbAdvSecLive9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o",
    );
    expect(scrubbed).not.toContain("cbAdvSecLive9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ");

    // Disabled family & disabled individual rule
    expect(
      runCryptoExchangeRules([{ filename: ".env", patch: toAddedPatch(rawLine) }], {
        enabled: false,
      }),
    ).toEqual([]);
    expect(
      runCryptoExchangeRules([{ filename: ".env", patch: toAddedPatch(rawLine) }], {
        disabledRules: [CRYPTO_EXCHANGE_RULE_IDS.BINANCE_CREDENTIALS],
      }),
    ).toEqual([]);

    // `.secureflow.json` gate-config integration shapes
    expect(
      resolveCryptoExchangeRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ cryptoExchangeRulesEnabled: false })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveCryptoExchangeRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ rules: { cryptoExchanges: false } })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveCryptoExchangeRuleOptions(
        parseSecureFlowConfig(
          JSON.stringify({
            rules: { disabledRules: [CRYPTO_EXCHANGE_RULE_IDS.KRAKEN_CREDENTIALS] },
          }),
        ),
      ).disabledRules,
    ).toContain(CRYPTO_EXCHANGE_RULE_IDS.KRAKEN_CREDENTIALS);

    // Repeated low-entropy string should be ignored
    expect(
      runCryptoExchangeRules([
        {
          filename: ".env",
          patch: toAddedPatch(`BINANCE_API_SECRET=${"a".repeat(64)}`),
        },
      ]),
    ).toEqual([]);

    // Zero findings on safe corpus
    expect(runCryptoExchangeRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
