import { describe, it, expect } from "vitest";
import { ArmorIQPolicyEngine } from "@/lib/armor/iq";
import { DEFAULT_GATE_CONFIG } from "@/lib/scanner/gate-config";
import { countBySeverity, riskWeight, toStoredSeverity, totalRiskScore } from "@/lib/severity";
import {
  applyPolicySeverityOverrides,
  isPolicySeverityOverridden,
  resolveEffectivePolicySeverity,
} from "./severity-override";

describe("Policy Severity Overrides, Blocking & Counts (#2603)", () => {
  it("resolves effective severity from per-user override and restores default on reset", () => {
    expect(resolveEffectivePolicySeverity("MEDIUM", null)).toBe("MEDIUM");
    expect(resolveEffectivePolicySeverity("MEDIUM", undefined)).toBe("MEDIUM");
    expect(resolveEffectivePolicySeverity("MEDIUM", "CRITICAL")).toBe("CRITICAL");
    expect(resolveEffectivePolicySeverity("CRITICAL", "INFO")).toBe("INFO");

    expect(isPolicySeverityOverridden("MEDIUM", null)).toBe(false);
    expect(isPolicySeverityOverridden("MEDIUM", "MEDIUM")).toBe(false);
    expect(isPolicySeverityOverridden("MEDIUM", "CRITICAL")).toBe(true);
    expect(isPolicySeverityOverridden("CRITICAL", "INFO")).toBe(true);
  });

  it("upgrades blocking and severity counts when a built-in policy is overridden to CRITICAL", () => {
    const engine = new ArmorIQPolicyEngine();
    const baseFindings = [
      {
        type: "Misconfig",
        severity: "MEDIUM" as const,
        ruleId: "CORS_WILDCARD_ORIGIN",
        matchedSignatures: ["CORS_WILDCARD_ORIGIN"],
        description: "Overly permissive CORS wildcard Access-Control-Allow-Origin: *",
        fileLocation: "src/server.ts",
        codeSnippet: 'res.setHeader("Access-Control-Allow-Origin", "*")',
      },
    ];

    // Default MEDIUM does not block under DEFAULT_GATE_CONFIG (blockOn: CRITICAL)
    expect(engine.evaluateFindings(baseFindings, DEFAULT_GATE_CONFIG)).toBe("REVIEW REQUIRED");
    expect(countBySeverity(baseFindings)).toEqual({
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 1,
      LOW: 0,
      NONE: 0,
    });

    // Team overrides "Enforce Strict CORS Policies" to CRITICAL -> PR is BLOCKED & CRITICAL count = 1
    const effectiveFindings = applyPolicySeverityOverrides(baseFindings, [
      {
        id: "builtin-cors",
        name: "Enforce Strict CORS Policies",
        defaultSeverity: "MEDIUM",
        severityOverride: "CRITICAL",
        severity: "CRITICAL",
        rules: { conditions: ["cors/*", "api/cors/*"] },
      },
    ]);

    expect(effectiveFindings[0]?.severity).toBe("CRITICAL");
    expect(effectiveFindings[0]?.matchedPolicyName).toBe("Enforce Strict CORS Policies");
    expect(engine.evaluateFindings(effectiveFindings, DEFAULT_GATE_CONFIG)).toBe("BLOCKED");
    expect(countBySeverity(effectiveFindings)).toEqual({
      CRITICAL: 1,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      NONE: 0,
    });
    expect(toStoredSeverity(effectiveFindings[0]?.severity)).toBe("CRITICAL");
    expect(riskWeight(effectiveFindings[0]?.severity)).toBe(10);
    expect(totalRiskScore(effectiveFindings)).toBe(10);
  });

  it("downgrades blocking and shifts counts to INFO when a CRITICAL policy is overridden to INFO", () => {
    const engine = new ArmorIQPolicyEngine();
    const piiFinding = [
      {
        type: "Vulnerability",
        severity: "CRITICAL" as const,
        description: "Logging sensitive PII user email to stdout",
        matchedSignatures: ["pii/leak"],
        fileLocation: "src/logger.ts",
        codeSnippet: "console.log(user.email)",
      },
    ];

    expect(engine.evaluateFindings(piiFinding, DEFAULT_GATE_CONFIG)).toBe("BLOCKED");

    const informationalFindings = applyPolicySeverityOverrides(piiFinding, [
      {
        id: "builtin-pii",
        name: "Prevent PII Logging",
        defaultSeverity: "CRITICAL",
        severityOverride: "INFO",
        severity: "INFO",
        rules: { conditions: ["logging/pii/*", "pii/leak"] },
      },
    ]);

    expect(informationalFindings[0]?.severity).toBe("INFO");
    expect(toStoredSeverity(informationalFindings[0]?.severity)).toBe("INFO");
    expect(engine.evaluateFindings(informationalFindings, DEFAULT_GATE_CONFIG)).toBe("PASS");
    expect(countBySeverity(informationalFindings).CRITICAL).toBe(0);
    expect(totalRiskScore(informationalFindings)).toBe(1);

    // Resetting override (severityOverride: null) restores default CRITICAL blocking behavior
    const resetFindings = applyPolicySeverityOverrides(piiFinding, [
      {
        id: "builtin-pii",
        name: "Prevent PII Logging",
        defaultSeverity: "CRITICAL",
        severityOverride: null,
        severity: "CRITICAL",
        rules: { conditions: ["logging/pii/*", "pii/leak"] },
      },
    ]);
    expect(resetFindings[0]?.severity).toBe("CRITICAL");
    expect(engine.evaluateFindings(resetFindings, DEFAULT_GATE_CONFIG)).toBe("BLOCKED");
  });

  it("applies custom policy severity overrides via rule conditions or policyName attribution", () => {
    const engine = new ArmorIQPolicyEngine();
    const customFindings = [
      {
        type: "Misconfig",
        severity: "LOW" as const,
        policyName: "Internal Debug Endpoint Guard",
        description: "Debug route exposed under /internal/debug",
        matchedSignatures: ["custom/internal-debug"],
        fileLocation: "src/app/api/internal/debug/route.ts",
        codeSnippet: "export async function GET() {}",
      },
    ];

    const overridden = applyPolicySeverityOverrides(customFindings, [
      {
        id: "custom-1",
        name: "Internal Debug Endpoint Guard",
        defaultSeverity: "LOW",
        severityOverride: "CRITICAL",
        severity: "CRITICAL",
        rules: { conditions: ["custom/internal-debug"] },
      },
    ]);

    expect(overridden[0]?.severity).toBe("CRITICAL");
    expect(engine.evaluateFindings(overridden, DEFAULT_GATE_CONFIG)).toBe("BLOCKED");
    expect(countBySeverity(overridden).CRITICAL).toBe(1);
  });

  it("leaves empty findings, wildcard-only conditions, and non-matching findings untouched", () => {
    expect(applyPolicySeverityOverrides([], [])).toEqual([]);

    const unrelatedFinding = [
      {
        type: "CodeQuality",
        severity: "LOW" as const,
        title: "Unused local variable",
        description: "Remove dead assignment in helper function",
        fileLocation: "src/helper.ts",
      },
    ];

    // Active overridden policies across built-ins and wildcards must NOT match unrelated findings
    const unchanged = applyPolicySeverityOverrides(unrelatedFinding, [
      {
        id: "builtin-sqli",
        name: "Enforce Parameterized Queries",
        defaultSeverity: "HIGH",
        severityOverride: "CRITICAL",
        severity: "CRITICAL",
        rules: { conditions: ["*", "*/*", "zq"] },
      },
      {
        id: "builtin-xss",
        name: "Prevent PII Logging",
        defaultSeverity: "HIGH",
        severityOverride: "CRITICAL",
        severity: "CRITICAL",
        rules: null,
      },
    ]);

    expect(unchanged[0]?.severity).toBe("LOW");
    expect(unchanged[0]?.matchedPolicyName).toBeUndefined();
  });

  it("matches by policyId attribution, multi-part condition tokens, and highest severity precedence", () => {
    const finding = [
      {
        type: "Vulnerability",
        severity: "MEDIUM" as const,
        title: "Template injection in email renderer",
        description: "Unsanitized user input passed to HTML template renderer",
        policyId: "policy-123",
        matchedSignatures: ["xss/template/render"],
      },
    ];

    const matched = applyPolicySeverityOverrides(finding, [
      {
        id: "policy-other",
        name: "XSS Guard",
        defaultSeverity: "MEDIUM",
        severityOverride: "HIGH",
        severity: "HIGH",
        rules: { conditions: ["template/*render*"] },
      },
      {
        id: "policy-123",
        name: "Strict Template Policy",
        defaultSeverity: "MEDIUM",
        severity: "CRITICAL", // implicit override via defaultSeverity !== severity
        rules: { conditions: [] },
      },
    ]);

    expect(matched[0]?.severity).toBe("CRITICAL");
    expect(matched[0]?.matchedPolicyId).toBe("policy-123");
    expect(matched[0]?.matchedPolicyName).toBe("Strict Template Policy");
  });
});
