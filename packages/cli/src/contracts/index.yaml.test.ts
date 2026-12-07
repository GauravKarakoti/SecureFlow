import { describe, it, expect } from "vitest";
import { parseSecureFlowYaml, validateSecureFlowYaml } from "./index.js";

describe("yaml-config contract parser & Zod validator (#2356)", () => {
  it("parses valid .secureflow.yml with ignore globs, policy overrides (map style), and minSeverity", () => {
    const yaml = [
      "version: 1",
      "minSeverity: high",
      "ignore:",
      '  - "docs/**"',
      '  - "**/*.md"',
      "  - tests/fixtures/**",
      "policies:",
      "  enforce-parameterized-queries: true",
      "  prevent-pii-logging: false",
      '  "Deny Public Cloud Storage": disabled',
      "  flag-known-vulnerable-dependencies:",
      "    enabled: true",
    ].join("\n");

    const res = parseSecureFlowYaml(yaml);
    expect(res.valid).toBe(true);
    expect(res.errors).toEqual([]);
    expect(res.config).toEqual({
      version: 1,
      minSeverity: "HIGH",
      ignore: ["docs/**", "**/*.md", "tests/fixtures/**"],
      policyOverrides: {
        "enforce-parameterized-queries": true,
        "prevent-pii-logging": false,
        "Deny Public Cloud Storage": false,
        "flag-known-vulnerable-dependencies": true,
      },
    });
  });

  it("parses enable/disable list style under policies and flow arrays", () => {
    const yaml = [
      'ignore: ["vendor/**", "generated/**"]',
      "minSeverity: CRITICAL",
      "policies:",
      "  enable:",
      "    - enforce-parameterized-queries",
      "  disable:",
      "    - prevent-pii-logging",
    ].join("\n");

    const res = parseSecureFlowYaml(yaml);
    expect(res.valid).toBe(true);
    expect(res.config?.minSeverity).toBe("CRITICAL");
    expect(res.config?.ignore).toEqual(["vendor/**", "generated/**"]);
    expect(res.config?.policyOverrides).toEqual({
      "enforce-parameterized-queries": true,
      "prevent-pii-logging": false,
    });
  });

  it("treats empty or comment-only .secureflow.yml as valid empty config", () => {
    const res = parseSecureFlowYaml("# only a comment\n---\n\n");
    expect(res.valid).toBe(true);
    expect(res.config).toEqual({
      version: 1,
      ignore: [],
      policyOverrides: {},
    });
  });

  it("reports YAML syntax errors with exact line number", () => {
    const badYaml = ["version: 1", "ignore:", '\t- "docs/**"'].join("\n");

    const res = parseSecureFlowYaml(badYaml);
    expect(res.valid).toBe(false);
    expect(res.config).toBeNull();
    expect(res.errors.length).toBeGreaterThan(0);
    expect(res.validationErrors[0]?.code).toBe("SYNTAX_ERROR");
    expect(res.validationErrors[0]?.line).toBe(3);
  });

  it("rejects unknown root keys, invalid minSeverity, and malformed globs via Zod", () => {
    const badSchemaYaml = [
      "version: 1",
      "minSeverity: EXTREME",
      "ignore:",
      '  - "src/[unclosed"',
      "unknownSetting: true",
    ].join("\n");

    const errors = validateSecureFlowYaml(badSchemaYaml);
    expect(errors.length).toBeGreaterThanOrEqual(3);

    const sevErr = errors.find((e) => e.code === "INVALID_SEVERITY");
    expect(sevErr?.line).toBe(2);

    const globErr = errors.find((e) => e.code === "INVALID_GLOB");
    expect(globErr?.line).toBe(4);

    const unknownErr = errors.find((e) => e.code === "UNKNOWN_KEY");
    expect(unknownErr?.line).toBe(5);
  });

  it("rejects duplicate keys and non-object top-level values", () => {
    const dupRes = parseSecureFlowYaml("minSeverity: LOW\nminSeverity: HIGH");
    expect(dupRes.valid).toBe(false);
    expect(dupRes.validationErrors[0]?.line).toBe(2);

    const listRoot = parseSecureFlowYaml("- docs/**\n- tests/**");
    expect(listRoot.valid).toBe(false);
    expect(listRoot.validationErrors[0]?.code).toBe("INVALID_TYPE");
  });

  it("parses and validates minBlockingSeverity / blockOn (#2509)", () => {
    const validRes = parseSecureFlowYaml("version: 1\nminBlockingSeverity: medium\n");
    expect(validRes.valid).toBe(true);
    expect(validRes.config?.minBlockingSeverity).toBe("MEDIUM");

    const aliasRes = parseSecureFlowYaml("blockOn: high\n");
    expect(aliasRes.valid).toBe(true);
    expect(aliasRes.config?.minBlockingSeverity).toBe("HIGH");

    const badRes = parseSecureFlowYaml("minBlockingSeverity: EXTREME\n");
    expect(badRes.valid).toBe(false);
    expect(badRes.validationErrors[0]?.code).toBe("INVALID_SEVERITY");
  });
});
