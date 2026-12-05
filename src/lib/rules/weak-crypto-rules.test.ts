import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  mergeWeakCryptoWithFindings,
  runWeakCryptoRules,
  scanFileWithWeakCryptoRules,
  scanSourceForWeakCrypto,
  WEAK_CRYPTO_RULE_IDS,
} from "./weak-crypto-rules";
import {
  isDefaultGate,
  parseSecureFlowConfig,
  resolveWeakCryptoRuleOptions,
} from "@/lib/scanner/gate-config";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

function readFixture(name: string): string {
  return fs.readFileSync(path.join(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function makeAddedPatchFile(filename: string, content: string): FileChange {
  const lines = content.split("\n");
  return {
    filename,
    patch: `@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => `+${l}`).join("\n")}`,
    content,
  };
}

describe("Weak cryptography and insecure randomness rules (#2131)", () => {
  describe("JavaScript / TypeScript fixtures", () => {
    it("flags all 5 weak crypto and PRNG classes with rule ID, severity, and one-line fix", () => {
      const source = readFixture("weak-crypto-js.vulnerable.ts");
      const findings = scanSourceForWeakCrypto(source, "src/auth/crypto.ts");

      const ruleIds = new Set(findings.map((f) => f.ruleId));
      expect(ruleIds.has(WEAK_CRYPTO_RULE_IDS.WEAK_HASH)).toBe(true);
      expect(ruleIds.has(WEAK_CRYPTO_RULE_IDS.WEAK_CIPHER_OR_ECB)).toBe(true);
      expect(ruleIds.has(WEAK_CRYPTO_RULE_IDS.STATIC_IV)).toBe(true);
      expect(ruleIds.has(WEAK_CRYPTO_RULE_IDS.INSECURE_RANDOM)).toBe(true);
      expect(ruleIds.has(WEAK_CRYPTO_RULE_IDS.WEAK_RSA_KEY)).toBe(true);
      expect(findings.length).toBeGreaterThanOrEqual(6);

      for (const finding of findings) {
        expect(finding.lineStart).toBeGreaterThan(0);
        expect(finding.oneLineFix.length).toBeGreaterThan(20);
        expect(["CRITICAL", "HIGH"]).toContain(finding.severity);
      }
    });

    it("does not flag safe crypto or non-security uses (ETags, UI shuffle)", () => {
      const source = readFixture("weak-crypto-js.safe.ts");
      const findings = scanSourceForWeakCrypto(source, "src/auth/crypto-safe.ts");
      expect(findings).toEqual([]);
    });
  });

  describe("Python fixtures", () => {
    it("flags all 5 weak crypto and PRNG classes in Python code", () => {
      const source = readFixture("weak-crypto-python.vulnerable.py");
      const findings = scanSourceForWeakCrypto(source, "app/auth/crypto.py");

      const ruleIds = new Set(findings.map((f) => f.ruleId));
      expect(ruleIds.has(WEAK_CRYPTO_RULE_IDS.WEAK_HASH)).toBe(true);
      expect(ruleIds.has(WEAK_CRYPTO_RULE_IDS.WEAK_CIPHER_OR_ECB)).toBe(true);
      expect(ruleIds.has(WEAK_CRYPTO_RULE_IDS.STATIC_IV)).toBe(true);
      expect(ruleIds.has(WEAK_CRYPTO_RULE_IDS.INSECURE_RANDOM)).toBe(true);
      expect(ruleIds.has(WEAK_CRYPTO_RULE_IDS.WEAK_RSA_KEY)).toBe(true);
      expect(findings.length).toBe(5);
    });

    it("does not flag safe Python crypto, asset checksums, or UI list shuffling", () => {
      const source = readFixture("weak-crypto-python.safe.py");
      const findings = scanSourceForWeakCrypto(source, "app/auth/crypto_safe.py");
      expect(findings).toEqual([]);
    });
  });

  describe("fingerprint merging and repository disabling", () => {
    it("merges deterministic findings with LLM findings by fingerprint without duplicating", () => {
      const file = makeAddedPatchFile(
        "src/auth/reset.ts",
        `const resetToken = Math.random().toString(36).slice(2);`,
      );
      const detFindings = runWeakCryptoRules([file], { repositoryId: "repo-1" });
      expect(detFindings).toHaveLength(1);

      const llmDuplicate: ScanFinding = {
        type: "Vulnerability",
        severity: "MEDIUM",
        description: "LLM flagged weak PRNG",
        fileLocation: "src/auth/reset.ts",
        codeSnippet: `const resetToken = Math.random().toString(36).slice(2);`,
        lineStart: 99,
        fingerprint: detFindings[0].fingerprint,
        dynamicFingerprint: detFindings[0].dynamicFingerprint,
      };
      const unrelatedLlm: ScanFinding = {
        type: "Logic Bug",
        severity: "LOW",
        description: "Other LLM finding",
        fileLocation: "src/other.ts",
        codeSnippet: "const x = 1;",
        lineStart: 5,
        fingerprint: "other-fp",
      };

      const merged = mergeWeakCryptoWithFindings([llmDuplicate, unrelatedLlm], detFindings);
      expect(merged).toHaveLength(2);
      expect(merged[0].matchedSignatures).toEqual([WEAK_CRYPTO_RULE_IDS.INSECURE_RANDOM]);
      expect(merged[0].description).toContain(WEAK_CRYPTO_RULE_IDS.INSECURE_RANDOM);
      expect(merged[1].fingerprint).toBe("other-fp");
    });

    it("scans only added lines in unified patches and honors .secureflow.json disable flags", () => {
      const patch = [
        "@@ -4,3 +4,4 @@",
        " export function ok(s: string) { return s; }",
        "-const oldHash = crypto.createHash('md5').update(password).digest('hex');",
        "+const pwHash = crypto.createHash('md5').update(password).digest('hex');",
      ].join("\n");

      const findings = scanFileWithWeakCryptoRules({
        filename: "src/auth/pw.ts",
        patch,
      });
      expect(findings).toHaveLength(1);
      expect(findings[0].lineStart).toBe(5);
      expect(findings[0].matchedSignatures).toEqual([WEAK_CRYPTO_RULE_IDS.WEAK_HASH]);

      const gateDisabled = parseSecureFlowConfig(JSON.stringify({ rules: { weakCrypto: false } }));
      expect(isDefaultGate(gateDisabled)).toBe(false);
      expect(resolveWeakCryptoRuleOptions(gateDisabled).enabled).toBe(false);
      expect(
        runWeakCryptoRules([{ filename: "src/auth/pw.ts", patch }], {
          enabled: resolveWeakCryptoRuleOptions(gateDisabled).enabled,
        }),
      ).toEqual([]);

      const singleRuleDisabled = parseSecureFlowConfig(
        JSON.stringify({ rules: { weakCrypto: { disabled: ["SEC_CRYPTO_WEAK_HASH"] } } }),
      );
      const opts = resolveWeakCryptoRuleOptions(singleRuleDisabled);
      expect(opts.enabled).toBe(true);
      expect(
        runWeakCryptoRules([{ filename: "src/auth/pw.ts", patch }], {
          disabledRules: opts.disabledRules,
        }),
      ).toEqual([]);
    });
  });
});
