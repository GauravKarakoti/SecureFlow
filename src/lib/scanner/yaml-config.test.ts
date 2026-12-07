import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  SECUREFLOW_YAML_FILE,
  parseTrustedYamlContent,
  loadBaseYamlConfig,
  loadTrustedYamlConfig,
  applyYamlPolicyOverrides,
  applyYamlBlockingSeverity,
  mergeYamlIgnorePaths,
  filterFindingsByMinSeverity,
  formatYamlConfigErrorNotice,
  normalizePolicyKey,
} from "./yaml-config";

function encodeFile(content: string) {
  return {
    data: {
      type: "file",
      content: Buffer.from(content, "utf8").toString("base64"),
      encoding: "base64",
    },
  };
}

function notFoundError() {
  return Object.assign(new Error("Not Found"), { status: 404 });
}

describe("repository .secureflow.yml configuration (#2356)", () => {
  const getContent = vi.fn();
  const pullsGet = vi.fn();
  const client = {
    rest: {
      repos: { getContent },
      pulls: { get: pullsGet },
    },
  };

  beforeEach(() => {
    getContent.mockReset();
    pullsGet.mockReset();
  });

  describe("parsing and Zod validation", () => {
    it("parses valid ignore globs, policy overrides, and minSeverity", () => {
      const yaml = [
        "version: 1",
        "minSeverity: high",
        "ignore:",
        '  - "docs/**"',
        '  - "**/*.md"',
        "policies:",
        "  enforce-parameterized-queries: false",
        "  prevent-pii-logging: true",
      ].join("\n");

      const parsed = parseTrustedYamlContent(yaml);
      expect(parsed.valid).toBe(true);
      expect(parsed.errors).toEqual([]);
      expect(parsed.config).toEqual({
        version: 1,
        minSeverity: "HIGH",
        ignore: ["docs/**", "**/*.md"],
        policyOverrides: {
          "enforce-parameterized-queries": false,
          "prevent-pii-logging": true,
        },
      });
    });

    it("returns readable errors without throwing when YAML or schema is invalid", () => {
      const bad = ["version: 2", "minSeverity: BOGUS", "unknownKey: 123"].join("\n");

      const parsed = parseTrustedYamlContent(bad);
      expect(parsed.valid).toBe(false);
      expect(parsed.config).toBeNull();
      expect(parsed.errors.length).toBeGreaterThanOrEqual(3);
      expect(parsed.errors.some((e) => e.includes("minSeverity"))).toBe(true);
      expect(parsed.errors.some((e) => e.includes("unknownKey"))).toBe(true);
    });
  });

  describe("base branch trust boundary", () => {
    it("reads .secureflow.yml strictly from baseRef and ignores PR head", async () => {
      getContent.mockResolvedValueOnce(
        encodeFile("version: 1\nminSeverity: CRITICAL\nignore:\n  - docs/**\n"),
      );

      const res = await loadTrustedYamlConfig(client as any, {
        owner: "acme",
        repo: "web",
        prNumber: 42,
        baseRef: "main",
      });

      expect(getContent).toHaveBeenCalledTimes(1);
      expect(getContent).toHaveBeenCalledWith({
        owner: "acme",
        repo: "web",
        path: SECUREFLOW_YAML_FILE,
        ref: "main",
      });
      expect(res.valid).toBe(true);
      expect(res.rawFound).toBe(true);
      expect(res.config?.minSeverity).toBe("CRITICAL");
    });

    it("looks up base.ref via pulls.get when baseRef is not supplied", async () => {
      pullsGet.mockResolvedValueOnce({ data: { base: { ref: "release/v2" } } });
      getContent.mockResolvedValueOnce(encodeFile("minSeverity: MEDIUM\n"));

      const res = await loadTrustedYamlConfig(client as any, {
        owner: "acme",
        repo: "web",
        prNumber: 77,
      });

      expect(pullsGet).toHaveBeenCalledWith({ owner: "acme", repo: "web", pull_number: 77 });
      expect(getContent).toHaveBeenCalledWith({
        owner: "acme",
        repo: "web",
        path: SECUREFLOW_YAML_FILE,
        ref: "release/v2",
      });
      expect(res.config?.minSeverity).toBe("MEDIUM");
    });

    it("falls back quietly when .secureflow.yml is absent (404)", async () => {
      getContent.mockRejectedValueOnce(notFoundError());

      const res = await loadBaseYamlConfig(client as any, {
        owner: "acme",
        repo: "web",
        baseRef: "main",
      });

      expect(res.rawFound).toBe(false);
      expect(res.valid).toBe(true);
      expect(res.config).toBeNull();
      expect(res.errors).toEqual([]);
    });

    it("returns parse errors and null config on invalid base-branch YAML so caller falls back", async () => {
      getContent.mockResolvedValueOnce(
        encodeFile("minSeverity: INVALID_LEVEL\nignore: not-a-list"),
      );

      const res = await loadBaseYamlConfig(client as any, {
        owner: "acme",
        repo: "web",
        baseRef: "main",
      });

      expect(res.rawFound).toBe(true);
      expect(res.valid).toBe(false);
      expect(res.config).toBeNull();
      expect(res.errors.length).toBeGreaterThanOrEqual(2);
    });
  });

  describe("precedence and filtering", () => {
    const dashboardPolicies = [
      {
        id: "p-sqli",
        name: "Enforce Parameterized Queries",
        description: "Use parameterized queries.",
        severity: "CRITICAL",
        action: "BLOCK",
        rules: {},
        isDefault: true,
        isActive: true,
      },
      {
        id: "p-custom",
        name: "Custom Org Rule",
        description: "Org-wide custom rule.",
        severity: "HIGH",
        action: "WARN",
        rules: {},
        isDefault: false,
        isActive: true,
      },
    ];

    it("falls back to dashboard policies when yaml config is null (absent or invalid)", () => {
      const result = applyYamlPolicyOverrides(dashboardPolicies, null);
      expect(result.policies).toHaveLength(2);
      expect(result.policies.map((p) => p.id)).toEqual(["p-sqli", "p-custom"]);
    });

    it("repo .secureflow.yml overrides dashboard policies (disable active & enable built-in)", () => {
      const parsed = parseTrustedYamlContent(
        ["policies:", "  enforce-parameterized-queries: false", "  prevent-pii-logging: true"].join(
          "\n",
        ),
      );
      expect(parsed.valid).toBe(true);

      const result = applyYamlPolicyOverrides(dashboardPolicies, parsed.config);
      const names = result.policies.map((p) => p.name);
      expect(names).not.toContain("Enforce Parameterized Queries");
      expect(names).toContain("Custom Org Rule");
      expect(names).toContain("Prevent PII Logging");
    });

    it("normalizes policy identifiers regardless of .md suffix or case", () => {
      expect(normalizePolicyKey("Enforce Parameterized Queries")).toBe(
        "enforce-parameterized-queries",
      );
      expect(normalizePolicyKey("enforce-parameterized-queries.md")).toBe(
        "enforce-parameterized-queries",
      );
    });

    it("merges YAML ignore globs additively with .secureflowignore without duplicates", () => {
      const parsed = parseTrustedYamlContent("ignore:\n  - docs/**\n  - generated/**\n");
      const merged = mergeYamlIgnorePaths(["docs/**", "dist/**"], parsed.config);
      expect(merged).toEqual(["docs/**", "dist/**", "generated/**"]);
    });

    it("filters findings strictly below minSeverity while keeping equal or higher", () => {
      const findings = [
        { type: "Low Info", severity: "LOW" },
        { type: "Medium CORS", severity: "MEDIUM" },
        { type: "High SSRF", severity: "HIGH" },
        { type: "Critical SQLi", severity: "CRITICAL" },
      ];

      expect(filterFindingsByMinSeverity(findings, "HIGH").map((f) => f.severity)).toEqual([
        "HIGH",
        "CRITICAL",
      ]);
      expect(filterFindingsByMinSeverity(findings, "CRITICAL").map((f) => f.severity)).toEqual([
        "CRITICAL",
      ]);
      expect(filterFindingsByMinSeverity(findings, undefined)).toHaveLength(4);
    });

    it("formats clear PR comment error notice when validation fails", () => {
      const notice = formatYamlConfigErrorNotice(["minSeverity: Invalid severity (line 2)"]);
      expect(notice).toContain(".secureflow.yml");
      expect(notice).toContain("fell back to your dashboard policies");
      expect(notice).toContain("minSeverity: Invalid severity (line 2)");
    });

    it("enables inactive org/custom dashboard policies by name from catalog without mutating defaults (#2509)", () => {
      const parsed = parseTrustedYamlContent(
        ["policies:", "  Strict SSRF Guard: enabled"].join("\n"),
      );
      expect(parsed.valid).toBe(true);

      const extraCatalog = [
        {
          id: "pol-ssrf-org",
          name: "Strict SSRF Guard",
          description: "Block internal metadata calls",
          severity: "CRITICAL",
          action: "BLOCK",
          rules: {},
          isDefault: false,
          isActive: false,
        },
      ];

      const result = applyYamlPolicyOverrides(
        dashboardPolicies,
        parsed.config,
        undefined,
        extraCatalog,
      );
      expect(result.policies.map((p) => p.name)).toContain("Strict SSRF Guard");
      // Original dashboardPolicies array remains isolated and untouched for other repos
      expect(dashboardPolicies.map((p) => p.name)).not.toContain("Strict SSRF Guard");
    });

    it("applies minBlockingSeverity / blockOn onto gate config and ignores absent/invalid config (#2509)", () => {
      const parsed = parseTrustedYamlContent("version: 1\nminBlockingSeverity: medium\n");
      expect(parsed.valid).toBe(true);
      expect(parsed.config?.minBlockingSeverity).toBe("MEDIUM");

      const baseGate = { blockOn: "CRITICAL", reviewOn: "MEDIUM" };
      expect(applyYamlBlockingSeverity(baseGate, parsed.config)).toEqual({
        blockOn: "MEDIUM",
        reviewOn: "MEDIUM",
      });
      expect(applyYamlBlockingSeverity(baseGate, null)).toBe(baseGate);
    });
  });
});
