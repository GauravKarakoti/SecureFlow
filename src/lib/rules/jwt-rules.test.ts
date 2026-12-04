import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_JWT_MAX_EXPIRY_SECONDS,
  JWT_RULE_IDS,
  parseJwtDurationSeconds,
  runJwtSecurityRules,
  scanFileWithJwtRules,
  scanSourceForJwtMisuse,
} from "./jwt-rules";
import {
  isDefaultGate,
  parseSecureFlowConfig,
  resolveJwtRuleOptions,
} from "@/lib/scanner/gate-config";
import type { FileChange } from "@/lib/armor/scanner";

function readFixture(name: string): string {
  return fs.readFileSync(path.join(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function makeFile(filename: string, content: string, usePatch = false): FileChange {
  if (usePatch) {
    const patch = content
      .split("\n")
      .map((line) => `+${line}`)
      .join("\n");
    return {
      filename,
      patch: `@@ -0,0 +1,${content.split("\n").length} @@\n${patch}`,
      content,
    };
  }
  return {
    filename,
    patch: "",
    content,
  };
}

describe("JWT misuse detection security rules (#2134)", () => {
  describe("jsonwebtoken (JS/TS) fixtures", () => {
    it("flags all insecure jsonwebtoken examples with specific rule IDs and recommendations", () => {
      const source = readFixture("jwt-jsonwebtoken.vulnerable.ts");
      const findings = scanSourceForJwtMisuse(source, "src/auth/jwt-handler.ts");

      const ruleIds = new Set(findings.map((f) => f.ruleId));
      expect(ruleIds.has(JWT_RULE_IDS.MISSING_VERIFICATION)).toBe(true);
      expect(ruleIds.has(JWT_RULE_IDS.NONE_ALGORITHM)).toBe(true);
      expect(ruleIds.has(JWT_RULE_IDS.WEAK_LITERAL_SECRET)).toBe(true);
      expect(ruleIds.has(JWT_RULE_IDS.EXCESSIVE_EXPIRY)).toBe(true);

      // Should detect both jwt.decode() without verification and ignoreExpiration: true
      const missingVerif = findings.filter((f) => f.ruleId === JWT_RULE_IDS.MISSING_VERIFICATION);
      expect(missingVerif.length).toBeGreaterThanOrEqual(2);

      // Should detect both 30d expiresIn and missing expiresIn on jwt.sign()
      const expiryFindings = findings.filter((f) => f.ruleId === JWT_RULE_IDS.EXCESSIVE_EXPIRY);
      expect(expiryFindings.length).toBeGreaterThanOrEqual(2);

      for (const finding of findings) {
        expect(finding.remediation.length).toBeGreaterThan(20);
        expect(finding.oneLineFix.length).toBeGreaterThan(10);
      }
    });

    it("does not flag safe jsonwebtoken verification and signing code", () => {
      const source = readFixture("jwt-jsonwebtoken.safe.ts");
      const findings = scanSourceForJwtMisuse(source, "src/auth/jwt-safe.ts");
      expect(findings).toEqual([]);
    });
  });

  describe("PyJWT (Python) fixtures", () => {
    it("flags all insecure PyJWT examples", () => {
      const source = readFixture("jwt-pyjwt.vulnerable.py");
      const findings = scanSourceForJwtMisuse(source, "app/auth/jwt_service.py");

      const ruleIds = new Set(findings.map((f) => f.ruleId));
      expect(ruleIds.has(JWT_RULE_IDS.MISSING_VERIFICATION)).toBe(true);
      expect(ruleIds.has(JWT_RULE_IDS.NONE_ALGORITHM)).toBe(true);
      expect(ruleIds.has(JWT_RULE_IDS.WEAK_LITERAL_SECRET)).toBe(true);
      expect(ruleIds.has(JWT_RULE_IDS.EXCESSIVE_EXPIRY)).toBe(true);

      // verify=False, verify_signature: False, verify_exp: False
      const missingVerif = findings.filter((f) => f.ruleId === JWT_RULE_IDS.MISSING_VERIFICATION);
      expect(missingVerif.length).toBe(3);

      // timedelta(days=90) and missing 'exp' in jwt.encode()
      const expiryFindings = findings.filter((f) => f.ruleId === JWT_RULE_IDS.EXCESSIVE_EXPIRY);
      expect(expiryFindings.length).toBe(2);
    });

    it("does not flag safe PyJWT verification and signing code", () => {
      const source = readFixture("jwt-pyjwt.safe.py");
      const findings = scanSourceForJwtMisuse(source, "app/auth/jwt_safe.py");
      expect(findings).toEqual([]);
    });
  });

  describe("configurable maxExpirySeconds", () => {
    it("parses JWT duration strings accurately", () => {
      expect(parseJwtDurationSeconds("15m")).toBe(900);
      expect(parseJwtDurationSeconds("2h")).toBe(7200);
      expect(parseJwtDurationSeconds("7d")).toBe(604800);
      expect(parseJwtDurationSeconds("3600")).toBe(3600);
      expect(parseJwtDurationSeconds("never")).toBe(Infinity);
      expect(parseJwtDurationSeconds("none")).toBe(Infinity);
    });

    it("flags tokens exceeding a stricter maxExpirySeconds while permitting compliant ones", () => {
      const jsSource = `
        const shortTok = jwt.sign({ sub }, process.env.JWT_SECRET!, { algorithm: "HS256", expiresIn: "30m" });
        const longTok = jwt.sign({ sub }, process.env.JWT_SECRET!, { algorithm: "HS256", expiresIn: "2h" });
      `;
      const strictFindings = scanSourceForJwtMisuse(jsSource, "auth.ts", {
        maxExpirySeconds: 3600,
      });
      expect(strictFindings).toHaveLength(1);
      expect(strictFindings[0].ruleId).toBe(JWT_RULE_IDS.EXCESSIVE_EXPIRY);
      expect(strictFindings[0].snippet).toContain('expiresIn: "2h"');

      const pySource = `
        exp_ok = datetime.now(timezone.utc) + timedelta(minutes=30)
        t1 = jwt.encode({"sub": uid, "exp": exp_ok}, os.environ["JWT_SECRET"], algorithm="HS256")
        exp_long = datetime.now(timezone.utc) + timedelta(hours=2)
        t2 = jwt.encode({"sub": uid, "exp": exp_long}, os.environ["JWT_SECRET"], algorithm="HS256")
      `;
      const pyStrictFindings = scanSourceForJwtMisuse(pySource, "auth.py", {
        maxExpirySeconds: 3600,
      });
      expect(pyStrictFindings).toHaveLength(1);
      expect(pyStrictFindings[0].ruleId).toBe(JWT_RULE_IDS.EXCESSIVE_EXPIRY);
      expect(pyStrictFindings[0].snippet).toContain("timedelta(hours=2)");
    });

    it("allows longer tokens when maxExpirySeconds is explicitly increased", () => {
      const jsSource = `
        export function issueToken(sub: string) {
          return jwt.sign({ sub }, process.env.JWT_SECRET!, { algorithm: "HS256", expiresIn: "3d" });
        }
      `;
      expect(
        scanSourceForJwtMisuse(jsSource, "auth.ts", {
          maxExpirySeconds: DEFAULT_JWT_MAX_EXPIRY_SECONDS,
        }),
      ).toHaveLength(1);
      expect(scanSourceForJwtMisuse(jsSource, "auth.ts", { maxExpirySeconds: 604800 })).toEqual([]);
    });

    it("parses rules.jwt configuration from .secureflow.json and resolves options", () => {
      const parsed = parseSecureFlowConfig(
        JSON.stringify({
          rules: {
            jwt: {
              enabled: true,
              maxExpiry: "2h",
              disabled: ["SEC_JWT_WEAK_LITERAL_SECRET"],
            },
          },
        }),
      );
      expect(isDefaultGate(parsed)).toBe(false);

      const resolved = resolveJwtRuleOptions(parsed);
      expect(resolved.enabled).toBe(true);
      expect(resolved.maxExpirySeconds).toBe(7200);
      expect(resolved.disabledRules).toContain("SEC_JWT_WEAK_LITERAL_SECRET");

      const disabledConfig = parseSecureFlowConfig(JSON.stringify({ rules: { jwt: false } }));
      expect(resolveJwtRuleOptions(disabledConfig).enabled).toBe(false);
    });
  });

  describe("diff scanning and rule controls", () => {
    it("scans only added lines in unified patches and preserves line numbers", () => {
      const patch = [
        "@@ -10,4 +10,5 @@",
        " const ok = jwt.verify(sessionToken, process.env.JWT_SECRET!, { algorithms: ['HS256'] });",
        "-const old = jwt.decode(removedToken);",
        "+const unsafe = jwt.decode(unverifiedToken);",
        " // jwt.decode(commentedToken) in comment should be ignored",
      ].join("\n");

      const findings = scanFileWithJwtRules({
        filename: "src/middleware/auth.ts",
        patch,
      });

      expect(findings).toHaveLength(1);
      expect(findings[0].lineStart).toBe(11);
      expect(findings[0].matchedSignatures).toEqual([JWT_RULE_IDS.MISSING_VERIFICATION]);
    });

    it("respects enabled: false and per-rule disabledRules in runJwtSecurityRules", () => {
      const file = makeFile(
        "src/auth.ts",
        `jwt.sign({ sub: "1" }, "short-secret", { expiresIn: "15m" });`,
        true,
      );
      expect(runJwtSecurityRules([file], { enabled: false })).toEqual([]);
      expect(
        runJwtSecurityRules([file], { disabledRules: [JWT_RULE_IDS.WEAK_LITERAL_SECRET] }),
      ).toEqual([]);
    });
  });
});
