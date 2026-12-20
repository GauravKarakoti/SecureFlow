import { describe, expect, it } from "vitest";
import {
  DETERMINISTIC_RULE_REGISTRY,
  NO_CWE_VALUE,
  RULES_LIST_SCHEMA_VERSION,
  buildRulesListJsonPayload,
  getRegisteredRules,
  validateRuleRegistry,
  type RuleRegistryEntry,
} from "./contracts/index.js";
import {
  filterRegisteredRules,
  formatRulesListJson,
  formatRulesListTable,
  handleRulesCommand,
} from "./rules.js";

describe("Deterministic Rule Registry & `secureflow rules list` (#2908)", () => {
  it("validates every registered rule has complete metadata", () => {
    const validation = validateRuleRegistry(DETERMINISTIC_RULE_REGISTRY);
    expect(validation.errors).toEqual([]);
    expect(validation.valid).toBe(true);
    expect(DETERMINISTIC_RULE_REGISTRY.length).toBeGreaterThan(50);
  });

  it("fails validation when a registered rule is missing metadata or has invalid fields", () => {
    const validSample: RuleRegistryEntry = {
      id: "SEC_TEST_RULE",
      name: "Test Rule",
      family: "patterns",
      cwe: "CWE-79",
      defaultSeverity: "HIGH",
      languages: ["typescript"],
      disableKeys: ['disabledRules: ["SEC_TEST_RULE"]'],
      description: "Detects a test vulnerability.",
    };

    const invalidCases: RuleRegistryEntry[][] = [
      [{ ...validSample, id: "" }],
      [{ ...validSample, name: "   " }],
      [{ ...validSample, family: "" }],
      [{ ...validSample, cwe: "" }],
      [{ ...validSample, cwe: "79" }],
      [{ ...validSample, languages: [] }],
      [{ ...validSample, disableKeys: [] }],
      [{ ...validSample, description: "" }],
      [validSample, validSample],
    ];

    for (const entries of invalidCases) {
      const res = validateRuleRegistry(entries);
      expect(res.valid).toBe(false);
      expect(res.errors.length).toBeGreaterThan(0);
    }
  });

  it("shows explicit 'none' CWE value for rules without a CWE in both table and --json outputs", () => {
    const registered = getRegisteredRules();
    const unmapped = registered.filter((rule) => rule.cwe === NO_CWE_VALUE);
    expect(unmapped.length).toBeGreaterThan(0);

    const jsonResult = handleRulesCommand(["rules", "list", "--json"]);
    expect(jsonResult.exitCode).toBe(0);
    const parsed = JSON.parse(jsonResult.output) as ReturnType<typeof buildRulesListJsonPayload>;

    for (const rule of unmapped) {
      const jsonRule = parsed.rules.find((entry) => entry.id === rule.id);
      expect(jsonRule).toBeDefined();
      expect(jsonRule?.cwe).toBe("none");
    }

    const tableResult = handleRulesCommand(["rules", "list"]);
    expect(tableResult.exitCode).toBe(0);
    for (const rule of unmapped) {
      const line = tableResult.output.split("\n").find((row) => row.includes(rule.id));
      expect(line).toBeDefined();
      expect(line).toContain(" none ");
    }
  });

  it("emits stable, documented JSON schema from --json generated from the registry", () => {
    const first = handleRulesCommand(["rules", "list", "--json"]);
    const second = handleRulesCommand(["rules", "list", "--json"]);

    expect(first.exitCode).toBe(0);
    expect(first.output).toBe(second.output);

    const payload = JSON.parse(first.output) as Record<string, unknown>;
    expect(payload.schemaVersion).toBe(RULES_LIST_SCHEMA_VERSION);
    expect(payload.totalRules).toBe(DETERMINISTIC_RULE_REGISTRY.length);
    expect(payload.configExamples).toEqual({
      disableRuleById: {
        rules: {
          disabledRules: [getRegisteredRules()[0]!.id],
        },
      },
      disableRuleFamily: {
        rules: {
          patterns: false,
        },
      },
    });

    const rules = payload.rules as RuleRegistryEntry[];
    expect(Array.isArray(rules)).toBe(true);
    expect(rules.length).toBe(DETERMINISTIC_RULE_REGISTRY.length);

    for (const rule of rules) {
      expect(Object.keys(rule).sort()).toEqual([
        "cwe",
        "defaultSeverity",
        "description",
        "disableKeys",
        "family",
        "id",
        "languages",
        "name",
      ]);
      expect(rule.id.length).toBeGreaterThan(0);
      expect(rule.cwe === "none" || /^CWE-\d+$/.test(rule.cwe)).toBe(true);
      expect(rule.languages.length).toBeGreaterThan(0);
      expect(rule.disableKeys.length).toBeGreaterThan(0);
    }
  });

  it("renders human-readable table with ID, CWE, severity, languages, and disable keys", () => {
    const table = formatRulesListTable();
    expect(table).toContain("RULE ID");
    expect(table).toContain("CWE");
    expect(table).toContain("SEVERITY");
    expect(table).toContain("LANGUAGES / FRAMEWORKS");
    expect(table).toContain("DISABLE KEYS (.secureflow.json)");
    expect(table).toContain("SEC_PY_TLS_VERIFY_DISABLED");
    expect(table).toContain("CWE-295");
    expect(table).toContain("rules.patterns: false");
  });

  it("supports filtering by --severity, --family, and --language", () => {
    const filtered = filterRegisteredRules({
      severity: "critical",
      family: "patterns",
      language: "python",
    });
    expect(filtered.length).toBeGreaterThan(0);
    expect(
      filtered.every(
        (r) =>
          r.defaultSeverity === "CRITICAL" &&
          r.family === "patterns" &&
          r.languages.includes("python"),
      ),
    ).toBe(true);

    const cliRes = handleRulesCommand([
      "rules",
      "list",
      "--json",
      "--severity=high",
      "--family",
      "ssrf",
      "--language",
      "express",
    ]);
    expect(cliRes.exitCode).toBe(0);
    const parsed = JSON.parse(cliRes.output) as ReturnType<typeof buildRulesListJsonPayload>;
    expect(parsed.totalRules).toBeGreaterThan(0);
    expect(parsed.rules.every((r) => r.family === "ssrf")).toBe(true);

    const formatted = formatRulesListJson(filtered);
    expect(JSON.parse(formatted).totalRules).toBe(filtered.length);
  });

  it("handles help and invalid arguments gracefully", () => {
    const helpRes = handleRulesCommand(["rules", "--help"]);
    expect(helpRes.exitCode).toBe(0);
    expect(helpRes.output).toContain("secureflow rules list [options]");

    const unknownSub = handleRulesCommand(["rules", "unknown"]);
    expect(unknownSub.exitCode).toBe(1);
    expect(unknownSub.output).toContain('Unknown rules subcommand "unknown"');

    const badSeverity = handleRulesCommand(["rules", "list", "--severity", "EXTREME"]);
    expect(badSeverity.exitCode).toBe(1);
    expect(badSeverity.output).toContain('Invalid severity "EXTREME"');

    const unknownFlag = handleRulesCommand(["rules", "list", "--bogus"]);
    expect(unknownFlag.exitCode).toBe(1);
    expect(unknownFlag.output).toContain('Unknown option "--bogus"');
  });
});
