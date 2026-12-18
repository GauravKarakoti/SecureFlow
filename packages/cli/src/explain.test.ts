import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  ALL_BUILTIN_RULES,
  findRuleExplanation,
  getRuleSuggestions,
  formatRuleExplanation,
  formatRuleList,
  handleExplainCommand,
  levenshteinDistance,
  type RuleExplanation,
} from "./explain.js";
import { WORKFLOW_RULES } from "./workflow-rules.js";
import { QNX_BUILD_RULES } from "./qnx-build-rules.js";
import { QNX_RULES } from "./qnx-ddk-rules.js";
import { VALID_SEVERITIES } from "./scanner.js";

describe("Rule Explanation Engine (secureflow explain #2142)", () => {
  describe("Built-in Rule Metadata Completeness", () => {
    it("confirms every built-in rule has complete explain content", () => {
      expect(ALL_BUILTIN_RULES.length).toBeGreaterThan(20);

      for (const rule of ALL_BUILTIN_RULES) {
        // ID & Title
        expect(rule.id, `Rule ID must be non-empty string`).toBeTruthy();
        expect(rule.name, `Rule ${rule.id} must have a name`).toBeTruthy();

        // Valid Severity
        expect(
          VALID_SEVERITIES.has(rule.severity),
          `Rule ${rule.id} has invalid severity: ${rule.severity}`,
        ).toBe(true);

        // Meaningful Description
        expect(
          rule.description,
          `Rule ${rule.id} must have a descriptive explanation`,
        ).toBeTruthy();
        expect(
          rule.description.length,
          `Rule ${rule.id} description too short`,
        ).toBeGreaterThanOrEqual(20);

        // Vulnerable and Fixed Code Examples
        expect(
          rule.vulnerableExample,
          `Rule ${rule.id} must have a vulnerable code example`,
        ).toBeTruthy();
        expect(rule.fixedExample, `Rule ${rule.id} must have a fixed code example`).toBeTruthy();

        // Further Reading Links
        expect(Array.isArray(rule.links), `Rule ${rule.id} links must be an array`).toBe(true);
        expect(
          rule.links.length,
          `Rule ${rule.id} must contain at least one documentation link`,
        ).toBeGreaterThanOrEqual(1);

        for (const link of rule.links) {
          expect(link).toMatch(/^https?:\/\//);
        }
      }
    });

    it("verifies all CI workflow rules have explain metadata", () => {
      for (const workflowRule of Object.values(WORKFLOW_RULES)) {
        const found = findRuleExplanation(workflowRule.id);
        expect(found, `Workflow rule ${workflowRule.id} must have explain metadata`).toBeDefined();
        expect(found?.severity).toBe(workflowRule.severity);
      }
    });

    it("verifies all QNX build rules have explain metadata", () => {
      for (const qnxBuildRule of Object.values(QNX_BUILD_RULES)) {
        const found = findRuleExplanation(qnxBuildRule.id);
        expect(found, `QNX build rule ${qnxBuildRule.id} must have explain metadata`).toBeDefined();
        expect(found?.severity).toBe(qnxBuildRule.severity);
      }
    });

    it("verifies all QNX DDK rules have explain metadata", () => {
      for (const qnxDdkRule of Object.values(QNX_RULES)) {
        const found = findRuleExplanation(qnxDdkRule.id);
        expect(found, `QNX DDK rule ${qnxDdkRule.id} must have explain metadata`).toBeDefined();
        expect(found?.severity).toBe(qnxDdkRule.severity);
      }
    });

    it("verifies AST semantic taint rules have explain metadata", () => {
      const astRuleIds = ["SECUREFLOW-010", "SECUREFLOW-011", "SECUREFLOW-012"];
      for (const id of astRuleIds) {
        const found = findRuleExplanation(id);
        expect(found, `AST rule ${id} must have explain metadata`).toBeDefined();
        expect(found?.vulnerableExample).toBeTruthy();
        expect(found?.fixedExample).toBeTruthy();
      }
    });

    it("verifies core secret logging rules have explain metadata", () => {
      const coreRuleIds = ["SECUREFLOW-000", "SECUREFLOW-001", "SECUREFLOW-002"];
      for (const id of coreRuleIds) {
        const found = findRuleExplanation(id);
        expect(found, `Core rule ${id} must have explain metadata`).toBeDefined();
      }
    });
  });

  describe("Rule Lookup & Normalization", () => {
    it("finds rules by exact case-insensitive ID", () => {
      expect(findRuleExplanation("WORKFLOW-UNPINNED-ACTION")).toBeDefined();
      expect(findRuleExplanation("workflow-unpinned-action")).toBeDefined();
      expect(findRuleExplanation("Workflow-Unpinned-Action")).toBeDefined();
    });

    it("finds rules with underscore separators or dashes interchangeably", () => {
      expect(findRuleExplanation("WORKFLOW_UNPINNED_ACTION")).toBeDefined();
      expect(findRuleExplanation("IAC_DOCKERFILE_USER_ROOT")).toBeDefined();
      expect(findRuleExplanation("iac-dockerfile-user-root")).toBeDefined();
    });

    it("finds rules by supported aliases", () => {
      expect(findRuleExplanation("console-secret-logging")?.id).toBe("SECUREFLOW-000");
      expect(findRuleExplanation("environment-variable")?.id).toBe("SECUREFLOW-001");
      expect(findRuleExplanation("secret-named-identifier")?.id).toBe("SECUREFLOW-002");
      expect(findRuleExplanation("PR-TARGET-CHECKOUT")?.id).toBe("WORKFLOW-PR-TARGET-CHECKOUT");
    });

    it("returns undefined for unknown rule ID", () => {
      expect(findRuleExplanation("UNKNOWN-RULE-XYZ")).toBeUndefined();
      expect(findRuleExplanation("")).toBeUndefined();
    });
  });

  describe("Levenshtein Distance & Fuzzy Suggestions", () => {
    it("computes accurate Levenshtein distance", () => {
      expect(levenshteinDistance("kitten", "sitting")).toBe(3);
      expect(levenshteinDistance("WORKFLOW", "WORKFLOW")).toBe(0);
      expect(levenshteinDistance("UNPINNED", "UNPINNED-ACTION")).toBe(7);
    });

    it("suggests close matches for misspelled rule IDs", () => {
      const suggestions = getRuleSuggestions("WORKFLOW-UNPINNED");
      expect(suggestions).toContain("WORKFLOW-UNPINNED-ACTION");

      const taintSuggestions = getRuleSuggestions("SECUREFLOW-01");
      expect(taintSuggestions.some((s) => s.startsWith("SECUREFLOW-01"))).toBe(true);

      const iacSuggestions = getRuleSuggestions("DOCKERFILE-ROOT");
      expect(iacSuggestions).toContain("IAC-DOCKERFILE-USER-ROOT");
    });
  });

  describe("Offline Command Execution (handleExplainCommand)", () => {
    const originalEnv = { ...process.env };

    beforeEach(() => {
      delete process.env.GROQ_API_KEY;
      delete process.env.OPENAI_API_KEY;
    });

    afterEach(() => {
      process.env = { ...originalEnv };
    });

    it("explains a valid rule without network or AI API keys", () => {
      const result = handleExplainCommand(["explain", "WORKFLOW-UNPINNED-ACTION"]);

      expect(result.exitCode).toBe(0);
      expect(result.output).toContain("WORKFLOW-UNPINNED-ACTION");
      expect(result.output).toContain("Action Not Pinned to Full Commit SHA");
      expect(result.output).toContain("Severity: MEDIUM");
      expect(result.output).toContain("Description:");
      expect(result.output).toContain("Vulnerable Example:");
      expect(result.output).toContain("Fixed Example:");
      expect(result.output).toContain("Further Reading:");
      expect(result.output).toContain("https://docs.github.com");
    });

    it("explains AST dynamic database query taint rule offline", () => {
      const result = handleExplainCommand(["explain", "SECUREFLOW-010"]);

      expect(result.exitCode).toBe(0);
      expect(result.output).toContain("SECUREFLOW-010");
      expect(result.output).toContain("Severity: CRITICAL");
      expect(result.output).toContain("Vulnerable Example:");
      expect(result.output).toContain("SELECT * FROM users");
      expect(result.output).toContain("Fixed Example:");
    });

    it("lists all available rules with --list flag and exits 0", () => {
      const result = handleExplainCommand(["explain", "--list"]);

      expect(result.exitCode).toBe(0);
      expect(result.output).toContain("SecureFlow Built-in Rules");
      expect(result.output).toContain("WORKFLOW-UNPINNED-ACTION");
      expect(result.output).toContain("SECUREFLOW-001");
      expect(result.output).toContain("IAC-DOCKERFILE-USER-ROOT");
      expect(result.output).toContain("CRITICAL");
      expect(result.output).toContain("HIGH");
    });

    it("lists all available rules with -l flag and exits 0", () => {
      const result = handleExplainCommand(["explain", "-l"]);

      expect(result.exitCode).toBe(0);
      expect(result.output).toContain("SecureFlow Built-in Rules");
    });

    it("shows rule list and usage when called with no arguments", () => {
      const result = handleExplainCommand(["explain"]);

      expect(result.exitCode).toBe(0);
      expect(result.output).toContain("Usage:");
      expect(result.output).toContain("secureflow explain <RULE_ID>");
      expect(result.output).toContain("secureflow explain --list");
    });

    it("suggests close matches and exits non-zero (code 1) for unknown rule ID", () => {
      const result = handleExplainCommand(["explain", "WORKFLOW-UNPINNED"]);

      expect(result.exitCode).toBe(1);
      expect(result.output).toContain('Unknown rule ID: "WORKFLOW-UNPINNED"');
      expect(result.output).toContain("Did you mean:");
      expect(result.output).toContain("WORKFLOW-UNPINNED-ACTION");
      expect(result.output).toContain(
        'Run "secureflow explain --list" to view all available rules.',
      );
    });

    it("exits non-zero with helpful suggestion when completely unknown ID is provided", () => {
      const result = handleExplainCommand(["explain", "completely-bogus-rule-999"]);

      expect(result.exitCode).toBe(1);
      expect(result.output).toContain('Unknown rule ID: "completely-bogus-rule-999"');
      expect(result.output).toContain(
        'Run "secureflow explain --list" to view all available rules.',
      );
    });
  });

  describe("Formatting Helpers", () => {
    it("formats individual rule explanation with all required sections", () => {
      const sampleRule: RuleExplanation = {
        id: "TEST-001",
        name: "Test Rule",
        severity: "HIGH",
        category: "Test Category",
        description: "Test description of the rule.",
        vulnerableExample: "const bad = 1;",
        fixedExample: "const good = 2;",
        links: ["https://example.com/docs"],
      };

      const formatted = formatRuleExplanation(sampleRule);
      expect(formatted).toContain("TEST-001 - Test Rule");
      expect(formatted).toContain("Severity: HIGH");
      expect(formatted).toContain("Category: Test Category");
      expect(formatted).toContain("📖 Description:\n   Test description of the rule.");
      expect(formatted).toContain("❌ Vulnerable Example:\n   const bad = 1;");
      expect(formatted).toContain("✅ Fixed Example:\n   const good = 2;");
      expect(formatted).toContain("🔗 Further Reading:\n   • https://example.com/docs");
    });

    it("formats rule list with tabular headers and count", () => {
      const listOutput = formatRuleList();
      expect(listOutput).toMatch(/SecureFlow Built-in Rules \(\d+ rules\)/);
      expect(listOutput).toContain("Rule ID");
      expect(listOutput).toContain("Severity");
      expect(listOutput).toContain("Name");
      expect(listOutput).toContain("Java (Spring/Servlet)");
      expect(listOutput).toContain("Go (net/http, Gin");
    });

    it("includes Java and Go in framework-aware rule explanations and aliases", () => {
      for (const id of [
        "SEC_SSRF",
        "SEC_OPEN_REDIRECT",
        "SEC_CORS_WILDCARD_CREDENTIALS",
        "SEC_COOKIE_MISSING_HTTPONLY",
      ]) {
        const rule = findRuleExplanation(id);
        expect(rule, `Alias ${id} must resolve`).toBeDefined();
        const formatted = formatRuleExplanation(rule!);
        expect(formatted).toContain("Java");
        expect(formatted).toContain("Go");
      }
    });
  });
});
