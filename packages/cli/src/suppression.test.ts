import { describe, it, expect } from "vitest";
import {
  parseIsoDateUtc,
  parseInlineDirective,
  parseAllDirectives,
  isViolationSuppressed,
  applyInlineSuppressions,
  hasExpiredSuppression,
} from "./suppression.js";
import { scanFile, formatScanResults } from "./scanner.js";
import { generateSarifReport, validateSarifDocument } from "./sarif.js";

describe("cli inline suppression directive engine (#2051)", () => {
  describe("parseIsoDateUtc", () => {
    it("parses valid YYYY-MM-DD dates in UTC", () => {
      const date = parseIsoDateUtc("2026-12-31");
      expect(date).not.toBeNull();
      expect(date?.getUTCFullYear()).toBe(2026);
      expect(date?.getUTCMonth()).toBe(11); // 0-based
      expect(date?.getUTCDate()).toBe(31);
    });

    it("rejects invalid date strings, leap overflows and out-of-range months", () => {
      expect(parseIsoDateUtc("2026-02-31")).toBeNull();
      expect(parseIsoDateUtc("2026-13-01")).toBeNull();
      expect(parseIsoDateUtc("not-a-date")).toBeNull();
      expect(parseIsoDateUtc("2026-1-1")).toBeNull();
      expect(parseIsoDateUtc("2026-04-31")).toBeNull();
    });
  });

  describe("parseInlineDirective", () => {
    const fixedNow = new Date("2026-06-01T12:00:00Z");

    it("parses // secureflow-ignore: <reason>", () => {
      const line = "console.log(key); // secureflow-ignore: test key for unit testing";
      const dir = parseInlineDirective(line, 42, fixedNow);
      expect(dir).not.toBeNull();
      expect(dir?.line).toBe(42);
      expect(dir?.reason).toBe("test key for unit testing");
      expect(dir?.hasReason).toBe(true);
      expect(dir?.isValid).toBe(true);
      expect(dir?.rejectionReason).toBeUndefined();
    });

    it("parses # secureflow-ignore: <reason>", () => {
      const line = "  # secureflow-ignore: benign development credentials";
      const dir = parseInlineDirective(line, 10, fixedNow);
      expect(dir).not.toBeNull();
      expect(dir?.reason).toBe("benign development credentials");
      expect(dir?.isValid).toBe(true);
    });

    it("parses /* secureflow-ignore: <reason> */", () => {
      const line = "/* secureflow-ignore: mock secret in fixture */";
      const dir = parseInlineDirective(line, 5, fixedNow);
      expect(dir).not.toBeNull();
      expect(dir?.reason).toBe("mock secret in fixture");
      expect(dir?.isValid).toBe(true);
    });

    it("rejects directives without a reason", () => {
      const line = "console.log(key); // secureflow-ignore";
      const dir = parseInlineDirective(line, 15, fixedNow);
      expect(dir).not.toBeNull();
      expect(dir?.hasReason).toBe(false);
      expect(dir?.isValid).toBe(false);
      expect(dir?.rejectionReason).toContain("Missing required suppression justification reason");
    });

    it("parses [expires=YYYY-MM-DD] attribute and validates active expiration", () => {
      const line = "// secureflow-ignore[expires=2026-12-31]: temporary migration secret";
      const dir = parseInlineDirective(line, 20, fixedNow);
      expect(dir).not.toBeNull();
      expect(dir?.rawExpiry).toBe("2026-12-31");
      expect(dir?.isValid).toBe(true);
    });

    it("rejects directives where the expiration date has passed", () => {
      const line = "// secureflow-ignore[expires=2026-01-01]: expired temporary exemption";
      const dir = parseInlineDirective(line, 20, fixedNow);
      expect(dir).not.toBeNull();
      expect(dir?.isValid).toBe(false);
      expect(dir?.rejectionReason).toContain("Suppression directive expired on 2026-01-01");
    });

    it("rejects directives with malformed expiration dates", () => {
      const line = "// secureflow-ignore[expires=2026-02-31]: invalid leap day";
      const dir = parseInlineDirective(line, 20, fixedNow);
      expect(dir).not.toBeNull();
      expect(dir?.isValid).toBe(false);
      expect(dir?.rejectionReason).toContain("Malformed expiration date");
    });

    it("parses [rule=...] attribute", () => {
      const line = "// secureflow-ignore[rule=environment variable]: safe local dev env";
      const dir = parseInlineDirective(line, 30, fixedNow);
      expect(dir).not.toBeNull();
      expect(dir?.rule).toBe("environment variable");
      expect(dir?.isValid).toBe(true);
    });
  });

  describe("isViolationSuppressed & applyInlineSuppressions", () => {
    const fixedNow = new Date("2026-06-01T12:00:00Z");

    it("suppresses violation on the same line (trailing directive)", () => {
      const code = `
const apiKey = "mock-secret-key";
console.log(apiKey); // secureflow-ignore: intentional mock api key in unit test
const other = 123;
`;
      const result = scanFile("test.ts", code, undefined, { now: fixedNow });
      expect(result.violations).toHaveLength(0);
      expect(result.suppressedViolations).toHaveLength(1);
      expect(result.suppressedViolations?.[0]?.suppression?.reason).toBe(
        "intentional mock api key in unit test",
      );
    });

    it("suppresses violation on the preceding line", () => {
      const code = `
// secureflow-ignore: preceding line explanation
console.log(process.env.SECRET_TOKEN);
`;
      const result = scanFile("test.ts", code, undefined, { now: fixedNow });
      expect(result.violations).toHaveLength(0);
      expect(result.suppressedViolations).toHaveLength(1);
      expect(result.suppressedViolations?.[0]?.suppression?.reason).toBe(
        "preceding line explanation",
      );
    });

    it("does not suppress violation if directive is more than 1 line above", () => {
      const code = `
// secureflow-ignore: separated by empty line

console.log(process.env.SECRET_TOKEN);
`;
      const result = scanFile("test.ts", code, undefined, { now: fixedNow });
      expect(result.violations).toHaveLength(1);
      expect(result.suppressedViolations).toBeUndefined();
    });

    it("does not suppress violation when directive has no justification reason", () => {
      const code = `
// secureflow-ignore
console.log(process.env.SECRET_TOKEN);
`;
      const result = scanFile("test.ts", code, undefined, { now: fixedNow });
      expect(result.violations).toHaveLength(1);
    });

    it("does not suppress violation when directive is expired", () => {
      const code = `
// secureflow-ignore[expires=2025-01-01]: past date
console.log(process.env.SECRET_TOKEN);
`;
      const result = scanFile("test.ts", code, undefined, { now: fixedNow });
      expect(result.violations).toHaveLength(1);
    });

    it("ignores suppressions when ignoreSuppressions is true", () => {
      const code = `
// secureflow-ignore: valid reason
console.log(process.env.SECRET_TOKEN);
`;
      const result = scanFile("test.ts", code, undefined, {
        now: fixedNow,
        ignoreSuppressions: true,
      });
      expect(result.violations).toHaveLength(1);
      expect(result.suppressedViolations).toBeUndefined();
    });

    it("respects rule filter attribute on directives", () => {
      const code = `
// secureflow-ignore[rule=secret-named identifier]: only for secret identifier
console.log(process.env.SECRET_TOKEN);
`;
      // Here violation is "environment variable", but directive specifies "secret-named identifier"
      const result = scanFile("test.ts", code, undefined, { now: fixedNow });
      expect(result.violations).toHaveLength(1);
    });
  });

  describe("SARIF output with inline suppressions", () => {
    it("includes suppressions property in SARIF result and passes schema validation", () => {
      const code = `
console.log(secret_key); // secureflow-ignore: test fixture credentials
`;
      const scanResult = scanFile("src/test.ts", code);
      expect(scanResult.violations).toHaveLength(0);
      expect(scanResult.suppressedViolations).toHaveLength(1);

      const sarif = generateSarifReport([scanResult]);
      expect(sarif.runs[0]?.results).toHaveLength(1);

      const res = sarif.runs[0]?.results[0];
      expect(res?.suppressions).toBeDefined();
      expect(res?.suppressions).toHaveLength(1);
      expect(res?.suppressions?.[0]?.kind).toBe("inSource");
      expect(res?.suppressions?.[0]?.justification).toBe("test fixture credentials");
      expect(res?.suppressions?.[0]?.status).toBe("accepted");

      const validation = validateSarifDocument(sarif);
      expect(validation.valid).toBe(true);
      expect(validation.errors).toHaveLength(0);
    });
  });

  describe('RULE_ID reason="..." until=YYYY-MM-DD, Python/JS comments, rejected reporting & summaries (#2923)', () => {
    const fixedNow = new Date("2026-12-18T12:00:00Z");

    it('suppresses matching JS and Python violations using RULE_ID reason="..." until=YYYY-MM-DD on same or previous line', () => {
      const jsCode = [
        '// secureflow-ignore hardcoded-aws-key reason="Synthetic test fixture" until=2027-06-01',
        `const awsKey = "${["AKIA", "1234567890ABCDEF"].join("")}";`,
      ].join("\n");
      const pyCode = [
        '# secureflow-ignore hardcoded-aws-key reason="Pytest mock AWS ID" until=2027-06-01',
        `AWS_ACCESS_KEY = "${["AKIA", "1234567890ABCDEF"].join("")}"`,
        'print("secret_key=", secret_value) # secureflow-ignore console-secret-logging reason="Debug script" until=2027-06-01',
      ].join("\n");

      const jsResult = scanFile("src/fixture.js", jsCode, undefined, { now: fixedNow });
      expect(jsResult.violations).toHaveLength(0);
      expect(jsResult.suppressedViolations).toHaveLength(1);
      expect(jsResult.suppressedViolations?.[0]?.suppression?.reason).toBe(
        "Synthetic test fixture",
      );
      expect(jsResult.suppressedViolations?.[0]?.suppression?.expires).toBe("2027-06-01");
      expect(jsResult.rejectedSuppressions).toBeUndefined();

      const pyResult = scanFile("scripts/fixture.py", pyCode, undefined, { now: fixedNow });
      expect(pyResult.violations).toHaveLength(0);
      expect(pyResult.suppressedViolations?.length).toBeGreaterThanOrEqual(1);
      expect(pyResult.rejectedSuppressions).toBeUndefined();
    });

    it("rejects missing reasons, expired until dates, and invalid syntax/dates while reporting all suppressions in summaries", () => {
      const jsInvalid = [
        "// secureflow-ignore hardcoded-aws-key until=2027-01-01",
        `const k1 = "${["AKIA", "1234567890ABCDEF"].join("")}";`,
        '// secureflow-ignore hardcoded-github-token reason="Expired waiver" until=2026-01-01',
        `const k2 = "${["ghp_", "1234567890abcdefghij123456"].join("")}";`,
        '// secureflow-ignore hardcoded-stripe-key reason="Bad date" until=2026-02-30',
        `const k3 = "${["sk_live_", "1234567890abcdefghij123456"].join("")}";`,
        '// secureflow-ignore console-secret-logging reason="unterminated',
      ].join("\n");

      const res = scanFile("src/bad.js", jsInvalid, undefined, { now: fixedNow });
      // None of the three secrets are suppressed
      expect(res.violations).toHaveLength(3);
      expect(res.suppressedViolations).toBeUndefined();
      expect(res.rejectedSuppressions).toHaveLength(4);
      expect(res.rejectedSuppressions?.map((r) => r.status)).toEqual([
        "missing_reason",
        "expired",
        "invalid_expiry",
        "invalid_syntax",
      ]);

      const validJs = [
        '// secureflow-ignore hardcoded-aws-key reason="Allowed fixture" until=2027-06-01',
        `const awsCredential = "${["AKIA", "1234567890ABCDEF"].join("")}";`,
      ].join("\n");
      const validRes = scanFile("src/ok.js", validJs, undefined, { now: fixedNow });

      const textSummary = formatScanResults([res, validRes], "text");
      expect(textSummary).toContain("Rejected inline suppression in src/bad.js:1");
      expect(textSummary).toContain("Suppression directive expired on 2026-01-01");
      expect(textSummary).toContain(
        "Suppressed hardcoded-aws-key in src/ok.js:2 — reason: Allowed fixture (until 2027-06-01)",
      );

      const mdSummary = formatScanResults([res, validRes], "markdown");
      expect(mdSummary).toContain("### Suppressed Findings (1)");
      expect(mdSummary).toContain("### Rejected / Expired Suppressions (4)");

      const jsonSummary = JSON.parse(formatScanResults([res, validRes], "json"));
      expect(jsonSummary[0].rejectedSuppressions).toHaveLength(4);
      expect(jsonSummary[1].suppressedViolations).toHaveLength(1);
    });
  });

  describe("hardened directive validation and ruleId matching (#2452)", () => {
    const fixedNow = new Date("2026-06-01T12:00:00Z");

    it("parses block comments with trailing whitespace after closing delimiter", () => {
      const d = parseInlineDirective(
        "/* secureflow-ignore[rule=CUSTOM-001]: benchmark fixture */   ",
        1,
        fixedNow,
      );
      expect(d).not.toBeNull();
      expect(d?.isValid).toBe(true);
      expect(d?.rule).toBe("CUSTOM-001");
      expect(d?.reason).toBe("benchmark fixture");
    });

    it("rejects empty, duplicate, or unknown bracket attributes instead of permanently suppressing", () => {
      const emptyExpiry = parseInlineDirective(
        "// secureflow-ignore[expires=]: temp waiver",
        1,
        fixedNow,
      );
      expect(emptyExpiry?.isValid).toBe(false);
      expect(emptyExpiry?.rejectionReason).toMatch(/Missing expiration date/i);

      const emptyUntil = parseInlineDirective(
        "// secureflow-ignore[until=]: temp waiver",
        1,
        fixedNow,
      );
      expect(emptyUntil?.isValid).toBe(false);
      expect(emptyUntil?.rejectionReason).toMatch(/Missing expiration date/i);

      const emptyRule = parseInlineDirective(
        "// secureflow-ignore[rule=]: missing filter",
        1,
        fixedNow,
      );
      expect(emptyRule?.isValid).toBe(false);
      expect(emptyRule?.rejectionReason).toMatch(/Missing rule filter/i);

      const emptyRules = parseInlineDirective(
        "// secureflow-ignore[rules=]: missing filter",
        1,
        fixedNow,
      );
      expect(emptyRules?.isValid).toBe(false);
      expect(emptyRules?.rejectionReason).toMatch(/Missing rule filter/i);

      const unknownAttr = parseInlineDirective(
        "// secureflow-ignore[expres=2099-12-31]: typo must fail closed",
        1,
        fixedNow,
      );
      expect(unknownAttr?.isValid).toBe(false);
      expect(unknownAttr?.rejectionReason).toMatch(/Unknown suppression attribute/i);

      const dupExpiry = parseInlineDirective(
        "// secureflow-ignore[expires=2025-01-01, expires=2099-12-31]: smuggled",
        1,
        fixedNow,
      );
      expect(dupExpiry?.isValid).toBe(false);
      expect(dupExpiry?.rejectionReason).toMatch(/Duplicate "expires"/i);
    });

    it("matches [rule=<ruleId>] case-insensitively without reverse-substring false matches", () => {
      const content = [
        "// secureflow-ignore[rule=custom-001]: approved mock secret",
        'const token = "custom";',
      ].join("\n");

      const { activeViolations, suppressedViolations } = applyInlineSuppressions(
        [
          {
            line: 2,
            text: 'const token = "custom";',
            reason: "Custom regex secret pattern",
            severity: "HIGH",
            ruleId: "CUSTOM-001",
          },
          {
            line: 2,
            text: 'const token = "custom";',
            reason: "custom",
            severity: "HIGH",
            ruleId: "OTHER-999",
          },
        ],
        content,
        { now: fixedNow },
      );

      // CUSTOM-001 matches ruleId; OTHER-999 has short reason "custom" that previously matched via target.includes(actual)
      expect(suppressedViolations).toHaveLength(1);
      expect(suppressedViolations[0]?.ruleId).toBe("CUSTOM-001");
      expect(activeViolations).toHaveLength(1);
      expect(activeViolations[0]?.ruleId).toBe("OTHER-999");

      // Explicit ruleId takes precedence over reason substrings; legacy findings without ruleId never match reverse-substrings
      const reasonMentionResult = applyInlineSuppressions(
        [
          {
            line: 2,
            text: 'const token = "custom";',
            reason: "Similar to custom-001 pattern",
            severity: "HIGH",
            ruleId: "OTHER-999",
          },
          {
            line: 2,
            text: 'const token = "custom";',
            reason: "custom",
            severity: "HIGH",
          },
        ],
        content,
        { now: fixedNow },
      );
      expect(reasonMentionResult.suppressedViolations).toHaveLength(0);
      expect(reasonMentionResult.activeViolations).toHaveLength(2);

      const wildcardResult = applyInlineSuppressions(
        [
          {
            line: 2,
            text: 'const token = "secret";',
            reason: "arbitrary finding",
            severity: "HIGH",
            ruleId: "OTHER-999",
          },
        ],
        ["// secureflow-ignore[rule=*]: allow all on next line", 'const token = "secret";'].join(
          "\n",
        ),
        { now: fixedNow },
      );
      expect(wildcardResult.suppressedViolations).toHaveLength(1);
      expect(wildcardResult.activeViolations).toHaveLength(0);
    });

    it("checks cached suppression expiration via hasExpiredSuppression", () => {
      const suppressed = [
        {
          line: 2,
          text: "console.log(process.env.SECRET_TOKEN);",
          reason: "environment variable",
          suppression: {
            reason: "temporary waiver",
            expires: "2026-06-10",
            line: 1,
          },
        },
      ];

      expect(hasExpiredSuppression(suppressed, new Date("2026-06-05T00:00:00Z"))).toBe(false);
      expect(hasExpiredSuppression(suppressed, new Date("2026-06-11T00:00:00Z"))).toBe(true);
      expect(
        hasExpiredSuppression(
          [
            {
              line: 2,
              text: "x",
              reason: "r",
              suppression: { reason: "ok", line: 1 },
            },
          ],
          new Date("2026-06-11T00:00:00Z"),
        ),
      ).toBe(false);
    });
  });
});
