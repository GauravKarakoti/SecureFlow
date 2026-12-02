import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  analyzeRegexForRedos,
  REDOS_RULE_IDS,
  runRedosSecurityRules,
  scanFileWithRedosRules,
  scanSourceForRedos,
} from "./redos-rules";
import {
  isDefaultGate,
  parseSecureFlowConfig,
  resolveRedosRuleOptions,
} from "@/lib/scanner/gate-config";
import type { FileChange } from "@/lib/armor/scanner";

function readFixture(name: string): string {
  return fs.readFileSync(path.join(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function makeAddedFile(filename: string, content: string): FileChange {
  const lines = content.split("\n");
  return {
    filename,
    patch: `@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => `+${l}`).join("\n")}`,
    content,
  };
}

describe("ReDoS detection security rules (#2132)", () => {
  describe("JavaScript / TypeScript regex patterns", () => {
    it("flags nested quantifiers, overlapping alternations, and adjacent unbounded repetitions", () => {
      const source = readFixture("redos-js.vulnerable.ts");
      const findings = scanSourceForRedos(source, "src/validators/input.ts");

      expect(findings.length).toBe(4);
      const hazards = new Set(findings.map((f) => f.hazard));
      expect(hazards.has("nested_quantifier")).toBe(true);
      expect(hazards.has("overlapping_alternation")).toBe(true);
      expect(hazards.has("overlapping_repetition")).toBe(true);

      for (const finding of findings) {
        expect(finding.ruleId).toBe(REDOS_RULE_IDS.REDOS);
        expect(finding.lineStart).toBeGreaterThan(0);
        expect(finding.pattern.length).toBeGreaterThan(0);
        expect(finding.description).toContain(finding.pattern);
        expect(finding.oneLineFix.length).toBeGreaterThan(20);
      }
    });

    it("does not flag common safe regexes or arithmetic division operators", () => {
      const source = readFixture("redos-js.safe.ts");
      const findings = scanSourceForRedos(source, "src/validators/safe.ts");
      expect(findings).toEqual([]);
    });
  });

  describe("Python regex syntax", () => {
    it("flags vulnerable re.compile / re.match / re.search patterns", () => {
      const source = readFixture("redos-python.vulnerable.py");
      const findings = scanSourceForRedos(source, "app/validators/patterns.py");

      expect(findings.length).toBe(4);
      const hazards = new Set(findings.map((f) => f.hazard));
      expect(hazards.has("nested_quantifier")).toBe(true);
      expect(hazards.has("overlapping_alternation")).toBe(true);
      expect(hazards.has("overlapping_repetition")).toBe(true);
    });

    it("does not flag safe Python patterns including disjoint delimiters and atomic groups", () => {
      const source = readFixture("redos-python.safe.py");
      const findings = scanSourceForRedos(source, "app/validators/safe_patterns.py");
      expect(findings).toEqual([]);
    });
  });

  describe("budget bounds and malformed input resilience", () => {
    it("aborts safely without hanging on very long patterns", () => {
      const longPattern = "(".repeat(300) + "a+" + ")".repeat(300) + "+";
      const start = Date.now();
      const res = analyzeRegexForRedos(longPattern, { maxPatternLength: 200 });
      const elapsed = Date.now() - start;

      expect(res.vulnerable).toBe(false);
      expect(res.aborted).toBe("too_long");
      expect(elapsed).toBeLessThan(100);
    });

    it("aborts cleanly on malformed regex syntax and huge ASTs within strict budget", () => {
      const unbalanced = analyzeRegexForRedos("((([a-z+)+");
      expect(unbalanced.vulnerable).toBe(false);
      expect(unbalanced.aborted).toBe("malformed");

      const trailingEscape = analyzeRegexForRedos("(a+)+\\");
      expect(trailingEscape.vulnerable).toBe(false);
      expect(trailingEscape.aborted).toBe("malformed");

      const reversedRange = analyzeRegexForRedos("[z-a]+");
      expect(reversedRange.vulnerable).toBe(false);
      expect(reversedRange.aborted).toBe("malformed");

      const deepTree = "(".repeat(450) + "a" + ")".repeat(450);
      const start = Date.now();
      const nodeCap = analyzeRegexForRedos(deepTree, { maxPatternLength: 2000, budgetMs: 5 });
      expect(nodeCap.vulnerable).toBe(false);
      expect(Date.now() - start).toBeLessThan(100);
    });
  });

  describe("diff scanning and gate configuration", () => {
    it("scans only added lines in diffs and preserves line numbers", () => {
      const patch = [
        "@@ -5,3 +5,4 @@",
        " const safe = /^[a-z]+$/;",
        "-const oldRe = /(b+)+/;",
        "+const evilRe = /(a+)+/;",
        " // /(c+)+/ commented out",
      ].join("\n");

      const findings = scanFileWithRedosRules({
        filename: "src/utils/matcher.ts",
        patch,
      });

      expect(findings).toHaveLength(1);
      expect(findings[0].lineStart).toBe(6);
      expect(findings[0].matchedSignatures).toEqual([REDOS_RULE_IDS.REDOS]);
      expect(findings[0].description).toContain("(a+)+");
    });

    it("supports disabling via options and .secureflow.json", () => {
      const vuln = readFixture("redos-js.vulnerable.ts");
      const file = makeAddedFile("src/validators/input.ts", vuln);

      expect(runRedosSecurityRules([file], { enabled: false })).toEqual([]);
      expect(runRedosSecurityRules([file], { disabledRules: [REDOS_RULE_IDS.REDOS] })).toEqual([]);

      const parsed = parseSecureFlowConfig(JSON.stringify({ rules: { redos: false } }));
      expect(isDefaultGate(parsed)).toBe(false);
      expect(resolveRedosRuleOptions(parsed).enabled).toBe(false);
    });
  });
});
