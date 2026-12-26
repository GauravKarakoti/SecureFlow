import { describe, it, expect } from "vitest";
import { ArmorIQPolicyEngine, ArmorIQService } from "@/lib/armor/iq";
import { evaluatePolicyQuorum } from "@/lib/armor/policy-quorum";
import { buildScanCheckRunOutput } from "@/lib/scanner/check-run";
import {
  checkRunConclusion,
  findingCreateInput,
  storedRiskScore,
} from "@/lib/scanner/scan-persistence";
import { triagedVerdict } from "@/lib/triage/verdict";
import { DEFAULT_GATE_CONFIG } from "@/lib/scanner/gate-config";
import {
  isShadowFinding,
  normalizeEnforcementMode,
  partitionEnforcedAndShadowFindings,
  resolveEffectiveEnforcementMode,
  tagShadowFindings,
  type PolicyEnforcementCandidate,
} from "./enforcement-mode";
import type { ScanFinding } from "@/lib/armor/scanner";

function makeFinding(overrides: Partial<ScanFinding> = {}): ScanFinding {
  return {
    type: "Vulnerability",
    severity: "CRITICAL",
    description: "Potential SQL injection via raw string query",
    fileLocation: "src/db/users.ts",
    lineStart: 12,
    lineEnd: 14,
    codeSnippet: "db.query('SELECT * FROM users WHERE id=' + id)",
    ...overrides,
  };
}

describe("Policy enforcement modes & shadow conclusion isolation (#3201)", () => {
  it("normalizes and resolves template + toggle enforcement modes", () => {
    expect(normalizeEnforcementMode(undefined)).toBe("ENFORCE");
    expect(normalizeEnforcementMode("shadow")).toBe("SHADOW");
    expect(normalizeEnforcementMode("ENFORCE")).toBe("ENFORCE");
    expect(resolveEffectiveEnforcementMode("ENFORCE", "SHADOW")).toBe("SHADOW");
    expect(resolveEffectiveEnforcementMode("SHADOW", "ENFORCE")).toBe("ENFORCE");
    expect(resolveEffectiveEnforcementMode("SHADOW", null)).toBe("SHADOW");
  });

  it("tags findings matched only by shadow policies without shadowing enforced matches", () => {
    const policies: PolicyEnforcementCandidate[] = [
      {
        id: "pol-shadow",
        name: "Prevent PII Logging",
        severity: "CRITICAL",
        enforcementMode: "SHADOW",
        isActive: true,
        rules: ["console.log"],
      },
      {
        id: "pol-enforced",
        name: "Block Hardcoded Secrets",
        severity: "CRITICAL",
        enforcementMode: "ENFORCE",
        isActive: true,
        rules: ["secret"],
      },
    ];

    const shadowMatched = makeFinding({
      type: "Misconfig",
      description: "PII logged via console.log(email)",
      policyName: "Prevent PII Logging",
    });
    const enforcedMatched = makeFinding({
      type: "Secret",
      description: "Hardcoded API secret token",
      policyName: "Block Hardcoded Secrets",
    });

    const tagged = tagShadowFindings([shadowMatched, enforcedMatched], policies);
    expect(isShadowFinding(tagged[0])).toBe(true);
    expect(tagged[0]).toMatchObject({
      isShadow: true,
      shadowPolicyId: "pol-shadow",
      shadowPolicyName: "Prevent PII Logging",
    });
    expect(isShadowFinding(tagged[1])).toBe(false);
    expect(partitionEnforcedAndShadowFindings(tagged)).toEqual({
      enforced: [tagged[1]],
      shadow: [tagged[0]],
    });
  });

  it("keeps Check Run conclusion and gate verdict unchanged when shadow findings are present", () => {
    const engine = new ArmorIQPolicyEngine();
    const shadowCritical = makeFinding({
      severity: "CRITICAL",
      isShadow: true,
      shadowPolicyId: "pol-shadow",
      shadowPolicyName: "Experimental Rule",
    });
    const enforcedMedium = makeFinding({
      severity: "MEDIUM",
      fileLocation: "src/api/auth.ts",
      lineStart: 30,
      lineEnd: 30,
      isShadow: false,
    });

    // Only shadow critical finding -> PASS -> conclusion "success"
    const onlyShadowVerdict = engine.evaluateFindings([shadowCritical], DEFAULT_GATE_CONFIG);
    expect(onlyShadowVerdict).toBe("PASS");
    expect(checkRunConclusion(onlyShadowVerdict)).toBe("success");

    const checkRunOnlyShadow = buildScanCheckRunOutput({
      decision: onlyShadowVerdict,
      findingsCount: 1,
      fileCount: 1,
      findings: [shadowCritical],
    });
    expect(checkRunOnlyShadow.conclusion).toBe("success");
    expect(checkRunOnlyShadow.summary).toContain("[SHADOW]");
    expect(checkRunOnlyShadow.annotationBatches.flat()[0]).toMatchObject({
      annotation_level: "notice",
      title: expect.stringContaining("[SHADOW]"),
    });

    // Enforced MEDIUM (REVIEW REQUIRED -> action_required) + CRITICAL shadow -> still REVIEW REQUIRED / action_required
    const mixedVerdict = engine.evaluateFindings(
      [enforcedMedium, shadowCritical],
      DEFAULT_GATE_CONFIG,
    );
    expect(mixedVerdict).toBe("REVIEW REQUIRED");
    expect(checkRunConclusion(mixedVerdict)).toBe("action_required");

    // Switching policy to ENFORCE (isShadow: false) -> BLOCKED -> "failure"
    const enforcedNow = { ...shadowCritical, isShadow: false };
    const afterEnforceVerdict = engine.evaluateFindings(
      [enforcedMedium, enforcedNow],
      DEFAULT_GATE_CONFIG,
    );
    expect(afterEnforceVerdict).toBe("BLOCKED");
    expect(checkRunConclusion(afterEnforceVerdict)).toBe("failure");
  });

  it("excludes shadow findings from quorum risk, storedRiskScore, triage verdict, and proxy compilation while persisting markers", () => {
    const shadowCritical = makeFinding({
      severity: "CRITICAL",
      cwe: "CWE-89",
      isShadow: true,
      shadowPolicyId: "pol-shadow",
      shadowPolicyName: "Shadow SQL Rule",
    });

    expect(evaluatePolicyQuorum([shadowCritical]).decision).toBe("PASS");
    expect(storedRiskScore([shadowCritical])).toBe(0);
    expect(
      triagedVerdict(
        [
          {
            fingerprint: "fp-shadow",
            type: "VULNERABILITY",
            severity: "CRITICAL",
            fileLocation: "src/db.ts",
            codeSnippet: null,
            explanation: "shadow",
            lineStart: 1,
            lineEnd: 1,
            isShadow: true,
          },
        ],
        new Set(),
      ).decision,
    ).toBe("PASS");

    const persisted = findingCreateInput(shadowCritical);
    expect(persisted).toMatchObject({
      isShadow: true,
      shadowPolicyId: "pol-shadow",
      shadowPolicyName: "Shadow SQL Rule",
    });

    const compiled = ArmorIQService.compileToArmorIQPolicy([
      {
        id: "p1",
        isActive: true,
        enforcementMode: "SHADOW",
        rules: { action: "DENY", conditions: ["shadow/*"] },
      },
      {
        id: "p2",
        isActive: true,
        enforcementMode: "ENFORCE",
        rules: { action: "HOLD", conditions: ["enforced/*"] },
      },
    ]);
    expect(compiled.deny).toEqual([]);
    expect(compiled.hold).toEqual(["enforced/*"]);
  });
});
