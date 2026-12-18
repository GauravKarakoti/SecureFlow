import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import {
  scanSourceForCorsAndCookies,
  scanFileWithCorsCookieRules,
  runCorsCookieSecurityRules,
  CORS_COOKIE_RULE_IDS,
} from "./cors-cookie-rules";
import { parseSecureFlowConfig, resolveCorsCookieRuleOptions } from "@/lib/scanner/gate-config";
import type { FileChange } from "@/lib/armor/scanner";

const FIXTURES_DIR = path.join(__dirname, "fixtures");

function readFixture(name: string): string {
  return fs.readFileSync(path.join(FIXTURES_DIR, name), "utf-8");
}

function makeUnifiedPatch(filename: string, content: string): string {
  const lines = content.split(/\r?\n/);
  return (
    `--- a/${filename}\n+++ b/${filename}\n@@ -0,0 +1,${lines.length} @@\n` +
    lines.map((l) => `+${l}`).join("\n")
  );
}

describe("CORS and Cookie Misconfiguration Security Rules (#2163)", () => {
  describe("Express Fixtures (Vulnerable vs Safe)", () => {
    const vulnExpress = readFixture("cors-cookie-express.vulnerable.ts");
    const safeExpress = readFixture("cors-cookie-express.safe.ts");

    it("flags wildcard CORS with credentials, origin reflection, and insecure cookies in Express", () => {
      const findings = scanSourceForCorsAndCookies(vulnExpress, "src/server.ts");
      expect(findings.length).toBeGreaterThanOrEqual(4);

      // Verify Wildcard CORS with credentials
      const wildcardFindings = findings.filter(
        (f) => f.ruleId === CORS_COOKIE_RULE_IDS.CORS_WILDCARD_CREDENTIALS,
      );
      expect(wildcardFindings.length).toBeGreaterThanOrEqual(1);
      expect(wildcardFindings[0].cwe).toBe("CWE-942");
      expect(wildcardFindings[0].severity).toBe("HIGH");
      expect(wildcardFindings[0].oneLineFix).toContain("allowlist");

      // Verify Origin reflection without allowlist
      const reflectionFindings = findings.filter(
        (f) => f.ruleId === CORS_COOKIE_RULE_IDS.CORS_ORIGIN_REFLECTION,
      );
      expect(reflectionFindings.length).toBeGreaterThanOrEqual(1);
      expect(reflectionFindings[0].cwe).toBe("CWE-942");

      // Verify Missing cookie flags
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SAMESITE)).toBe(
        true,
      );
    });

    it("passes safe Express configuration with zero findings", () => {
      const findings = scanSourceForCorsAndCookies(safeExpress, "src/server.ts");
      expect(findings.length).toBe(0);
    });
  });

  describe("Flask Fixtures (Vulnerable vs Safe)", () => {
    const vulnFlask = readFixture("cors-cookie-flask.vulnerable.py");
    const safeFlask = readFixture("cors-cookie-flask.safe.py");

    it("flags wildcard CORS, unvalidated origin reflection, and insecure cookies/session settings in Flask", () => {
      const findings = scanSourceForCorsAndCookies(vulnFlask, "app/main.py");
      expect(findings.length).toBeGreaterThanOrEqual(4);

      expect(
        findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.CORS_WILDCARD_CREDENTIALS),
      ).toBe(true);
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.CORS_ORIGIN_REFLECTION)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SAMESITE)).toBe(
        true,
      );
    });

    it("passes safe Flask configuration with zero findings", () => {
      const findings = scanSourceForCorsAndCookies(safeFlask, "app/main.py");
      expect(findings.length).toBe(0);
    });
  });

  describe("Django Fixtures (Vulnerable vs Safe)", () => {
    const vulnDjango = readFixture("cors-cookie-django.vulnerable.py");
    const safeDjango = readFixture("cors-cookie-django.safe.py");

    it("flags CORS_ALLOW_ALL_ORIGINS with credentials and insecure cookie settings in Django", () => {
      const findings = scanSourceForCorsAndCookies(vulnDjango, "myproject/settings.py");
      expect(findings.length).toBeGreaterThanOrEqual(4);

      expect(
        findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.CORS_WILDCARD_CREDENTIALS),
      ).toBe(true);
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SAMESITE)).toBe(
        true,
      );
    });

    it("passes safe Django configuration with zero findings", () => {
      const findings = scanSourceForCorsAndCookies(safeDjango, "myproject/settings.py");
      expect(findings.length).toBe(0);
    });
  });

  describe("FastAPI Fixtures (Vulnerable vs Safe)", () => {
    const vulnFastAPI = readFixture("cors-cookie-fastapi.vulnerable.py");
    const safeFastAPI = readFixture("cors-cookie-fastapi.safe.py");

    it("flags CORSMiddleware with wildcard origin and credentials, and insecure cookies in FastAPI", () => {
      const findings = scanSourceForCorsAndCookies(vulnFastAPI, "api/app.py");
      expect(findings.length).toBeGreaterThanOrEqual(2);

      expect(
        findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.CORS_WILDCARD_CREDENTIALS),
      ).toBe(true);
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE)).toBe(
        true,
      );
    });

    it("passes safe FastAPI configuration with zero findings", () => {
      const findings = scanSourceForCorsAndCookies(safeFastAPI, "api/app.py");
      expect(findings.length).toBe(0);
    });
  });

  describe("Java / Spring & Servlet Fixtures (Vulnerable vs Safe)", () => {
    const vulnSpring = readFixture("cors-cookie-spring.vulnerable.java");
    const safeSpring = readFixture("cors-cookie-spring.safe.java");

    it("flags wildcard CORS with credentials, origin reflection, and insecure cookies in Spring/Servlet", () => {
      const findings = scanSourceForCorsAndCookies(
        vulnSpring,
        "src/main/java/com/example/security/config/InsecureWebConfig.java",
      );
      expect(findings.length).toBeGreaterThanOrEqual(5);

      expect(
        findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.CORS_WILDCARD_CREDENTIALS),
      ).toBe(true);
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.CORS_ORIGIN_REFLECTION)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SAMESITE)).toBe(
        true,
      );
    });

    it("passes safe Java / Spring configuration with explicit origins and secure cookies", () => {
      const findings = scanSourceForCorsAndCookies(
        safeSpring,
        "src/main/java/com/example/security/config/SafeWebConfig.java",
      );
      expect(findings.length).toBe(0);
    });

    it("respects rules.corsCookie: false and disabledRules on Java files", () => {
      const config = parseSecureFlowConfig(JSON.stringify({ rules: { corsCookie: false } }));
      const options = resolveCorsCookieRuleOptions(config);
      const file: FileChange = {
        filename: "InsecureWebConfig.java",
        patch: makeUnifiedPatch("InsecureWebConfig.java", vulnSpring),
      };
      expect(runCorsCookieSecurityRules([file], options)).toEqual([]);
      expect(runCorsCookieSecurityRules([file], { disabledRules: ["cors-cookie"] })).toEqual([]);
    });
  });

  describe("Go (net/http & Gin) Fixtures (Vulnerable vs Safe)", () => {
    const vulnGo = readFixture("cors-cookie-go.vulnerable.go");
    const safeGo = readFixture("cors-cookie-go.safe.go");

    it("flags wildcard CORS with credentials, origin reflection, and insecure net/http or Gin cookies", () => {
      const findings = scanSourceForCorsAndCookies(vulnGo, "internal/security/cors.go");
      expect(findings.length).toBeGreaterThanOrEqual(5);

      expect(
        findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.CORS_WILDCARD_CREDENTIALS),
      ).toBe(true);
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.CORS_ORIGIN_REFLECTION)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE)).toBe(
        true,
      );
      expect(findings.some((f) => f.ruleId === CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SAMESITE)).toBe(
        true,
      );
    });

    it("passes safe Go configuration with explicit origins, allowlist check, and secure cookie flags", () => {
      const findings = scanSourceForCorsAndCookies(safeGo, "internal/security/cors.go");
      expect(findings.length).toBe(0);
    });

    it("respects corsCookie: false on Go files", () => {
      const config = parseSecureFlowConfig(JSON.stringify({ corsCookie: false }));
      const options = resolveCorsCookieRuleOptions(config);
      const file: FileChange = {
        filename: "internal/security/cors.go",
        patch: makeUnifiedPatch("internal/security/cors.go", vulnGo),
      };
      expect(runCorsCookieSecurityRules([file], options)).toEqual([]);
    });
  });

  describe("Development Settings Downgrade", () => {
    const devFixture = readFixture("cors-cookie-dev.vulnerable.ts");

    it("downgrades findings to LOW severity when in development-only settings (NODE_ENV !== 'production')", () => {
      const findings = scanSourceForCorsAndCookies(devFixture, "src/server.ts");
      expect(findings.length).toBeGreaterThan(0);

      // Verify all findings in dev context are downgraded to LOW, not ignored
      for (const f of findings) {
        expect(f.severity).toBe("LOW");
        expect(f.isDevelopmentOnly).toBe(true);
        expect(f.description).toContain("Development configuration - downgraded to LOW severity");
      }
    });

    it("downgrades findings in Python when behind DEBUG = True", () => {
      const pythonDev = `
DEBUG = True

if DEBUG:
    CORS_ALLOW_ALL_ORIGINS = True
    CORS_ALLOW_CREDENTIALS = True
    SESSION_COOKIE_SECURE = False
      `;
      const findings = scanSourceForCorsAndCookies(pythonDev, "settings.py");
      expect(findings.length).toBeGreaterThanOrEqual(2);
      for (const f of findings) {
        expect(f.severity).toBe("LOW");
        expect(f.isDevelopmentOnly).toBe(true);
      }
    });
  });

  describe("Repository Configuration & Disabling via .secureflow.json", () => {
    const vulnExpress = readFixture("cors-cookie-express.vulnerable.ts");

    it("runs by default when no configuration disables it", () => {
      const file: FileChange = {
        filename: "src/server.ts",
        patch: makeUnifiedPatch("src/server.ts", vulnExpress),
      };
      const findings = runCorsCookieSecurityRules([file]);
      expect(findings.length).toBeGreaterThan(0);
    });

    it("disables specific rule via disabledRules: ['SEC_CORS_WILDCARD_CREDENTIALS']", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          disabledRules: ["SEC_CORS_WILDCARD_CREDENTIALS"],
        }),
      );
      const options = resolveCorsCookieRuleOptions(config);
      const file: FileChange = {
        filename: "src/server.ts",
        patch: makeUnifiedPatch("src/server.ts", vulnExpress),
      };
      const findings = runCorsCookieSecurityRules([file], options);
      expect(
        findings.some((f) => f.matchedSignatures?.includes("SEC_CORS_WILDCARD_CREDENTIALS")),
      ).toBe(false);
    });

    it("disables all cors-cookie rules via top-level corsCookie: false", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          corsCookie: false,
        }),
      );
      const options = resolveCorsCookieRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/server.ts",
        patch: makeUnifiedPatch("src/server.ts", vulnExpress),
      };
      const findings = runCorsCookieSecurityRules([file], options);
      expect(findings.length).toBe(0);
    });

    it("disables all cors-cookie rules via rules.corsCookie: false", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          rules: {
            corsCookie: false,
          },
        }),
      );
      const options = resolveCorsCookieRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/server.ts",
        patch: makeUnifiedPatch("src/server.ts", vulnExpress),
      };
      const findings = runCorsCookieSecurityRules([file], options);
      expect(findings.length).toBe(0);
    });

    it("disables all cors-cookie rules via disabledRules: ['cors-cookie']", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          disabledRules: ["cors-cookie"],
        }),
      );
      const options = resolveCorsCookieRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/server.ts",
        patch: makeUnifiedPatch("src/server.ts", vulnExpress),
      };
      const findings = runCorsCookieSecurityRules([file], options);
      expect(findings.length).toBe(0);
    });
  });

  describe("Diff Mode and Fingerprints", () => {
    it("only flags added lines and ignores unchanged context lines", () => {
      const patchWithSafeAdded = [
        "--- a/src/server.ts",
        "+++ b/src/server.ts",
        "@@ -1,5 +1,6 @@",
        " const app = express();",
        "-app.use(cors({ origin: '*', credentials: true }));",
        "+app.use(cors({ origin: ['https://example.com'], credentials: true }));",
        " return app;",
      ].join("\n");

      const file: FileChange = {
        filename: "src/server.ts",
        patch: patchWithSafeAdded,
      };

      const findings = scanFileWithCorsCookieRules(file);
      expect(findings.length).toBe(0);
    });

    it("computes deterministic fingerprint and dynamicFingerprint on findings", () => {
      const vulnExpress = readFixture("cors-cookie-express.vulnerable.ts");
      const file: FileChange = {
        filename: "src/server.ts",
        patch: makeUnifiedPatch("src/server.ts", vulnExpress),
      };

      const findings = scanFileWithCorsCookieRules(file, { repositoryId: "repo-999" });
      expect(findings.length).toBeGreaterThan(0);

      for (const f of findings) {
        expect(f.fingerprint).toBeDefined();
        expect(f.fingerprint?.length).toBe(64);
        expect(f.dynamicFingerprint).toBeDefined();
        expect(f.dynamicFingerprint?.length).toBe(64);
      }
    });
  });
});
