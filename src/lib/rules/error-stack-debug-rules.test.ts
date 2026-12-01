import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import {
  scanSourceForErrorStackAndDebug,
  scanFileWithErrorStackDebugRules,
  runErrorStackDebugRules,
  isTestOrDevelopmentFile,
  ERROR_STACK_DEBUG_RULE_IDS,
} from "./error-stack-debug-rules";
import {
  parseSecureFlowConfig,
  resolveErrorStackDebugRuleOptions,
} from "@/lib/scanner/gate-config";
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

describe("Deterministic Error Stack & Debug Mode Exposure Security Rules (#2164)", () => {
  describe("Express Fixtures (Vulnerable vs Safe)", () => {
    const vulnExpress = readFixture("error-exposure-express.vulnerable.ts");
    const safeExpress = readFixture("error-exposure-express.safe.ts");

    it("flags stack trace exposure, raw exception objects, and database errors in Express", () => {
      const findings = scanSourceForErrorStackAndDebug(vulnExpress, "src/server.ts");
      expect(findings.length).toBeGreaterThanOrEqual(4);

      // Verify Stack Trace Exposure
      const stackFindings = findings.filter(
        (f) => f.ruleId === ERROR_STACK_DEBUG_RULE_IDS.STACK_TRACE_EXPOSURE,
      );
      expect(stackFindings.length).toBeGreaterThanOrEqual(1);
      expect(stackFindings[0].cwe).toBe("CWE-209");
      expect(stackFindings[0].severity).toBe("HIGH");
      expect(stackFindings[0].oneLineFix).toContain("server-side");

      // Verify Raw Exception Object Exposure
      const exceptionFindings = findings.filter(
        (f) => f.ruleId === ERROR_STACK_DEBUG_RULE_IDS.EXCEPTION_OBJECT_EXPOSURE,
      );
      expect(exceptionFindings.length).toBeGreaterThanOrEqual(1);
      expect(exceptionFindings[0].cwe).toBe("CWE-209");
      expect(exceptionFindings[0].severity).toBe("MEDIUM");

      // Verify Database Error Exposure
      const dbFindings = findings.filter(
        (f) => f.ruleId === ERROR_STACK_DEBUG_RULE_IDS.DATABASE_ERROR_EXPOSURE,
      );
      expect(dbFindings.length).toBeGreaterThanOrEqual(1);
      expect(dbFindings[0].cwe).toBe("CWE-209");

      // Verify Production Debug Mode
      const debugFindings = findings.filter(
        (f) => f.ruleId === ERROR_STACK_DEBUG_RULE_IDS.PRODUCTION_DEBUG_MODE,
      );
      expect(debugFindings.length).toBeGreaterThanOrEqual(1);
      expect(debugFindings[0].cwe).toBe("CWE-489");
    });

    it("passes safe Express error handling with zero findings", () => {
      const findings = scanSourceForErrorStackAndDebug(safeExpress, "src/server.ts");
      expect(findings.length).toBe(0);
    });
  });

  describe("Flask Fixtures (Vulnerable vs Safe)", () => {
    const vulnFlask = readFixture("error-exposure-flask.vulnerable.py");
    const safeFlask = readFixture("error-exposure-flask.safe.py");

    it("flags traceback.format_exc(), raw str(e), and debug flags in Flask", () => {
      const findings = scanSourceForErrorStackAndDebug(vulnFlask, "app/main.py");
      expect(findings.length).toBeGreaterThanOrEqual(4);

      // Stack trace exposure
      expect(
        findings.some((f) => f.ruleId === ERROR_STACK_DEBUG_RULE_IDS.STACK_TRACE_EXPOSURE),
      ).toBe(true);

      // Exception object / str(e)
      expect(
        findings.some((f) => f.ruleId === ERROR_STACK_DEBUG_RULE_IDS.EXCEPTION_OBJECT_EXPOSURE),
      ).toBe(true);

      // Debug mode enabled (app.config['DEBUG'] = True, app.run(debug=True))
      const debugFindings = findings.filter(
        (f) => f.ruleId === ERROR_STACK_DEBUG_RULE_IDS.PRODUCTION_DEBUG_MODE,
      );
      expect(debugFindings.length).toBeGreaterThanOrEqual(2);
      expect(debugFindings[0].cwe).toBe("CWE-489");
      expect(debugFindings[0].severity).toBe("HIGH");
    });

    it("passes safe Flask error handling with zero findings", () => {
      const findings = scanSourceForErrorStackAndDebug(safeFlask, "app/main.py");
      expect(findings.length).toBe(0);
    });
  });

  describe("FastAPI Fixtures (Vulnerable vs Safe)", () => {
    const vulnFastAPI = readFixture("error-exposure-fastapi.vulnerable.py");
    const safeFastAPI = readFixture("error-exposure-fastapi.safe.py");

    it("flags traceback in HTTPException detail and raw str(e) in FastAPI", () => {
      const findings = scanSourceForErrorStackAndDebug(vulnFastAPI, "app/routers/items.py");
      expect(findings.length).toBeGreaterThanOrEqual(2);

      expect(
        findings.some((f) => f.ruleId === ERROR_STACK_DEBUG_RULE_IDS.STACK_TRACE_EXPOSURE),
      ).toBe(true);
      expect(
        findings.some((f) => f.ruleId === ERROR_STACK_DEBUG_RULE_IDS.EXCEPTION_OBJECT_EXPOSURE),
      ).toBe(true);
    });

    it("passes safe FastAPI error handling with zero findings", () => {
      const findings = scanSourceForErrorStackAndDebug(safeFastAPI, "app/routers/items.py");
      expect(findings.length).toBe(0);
    });
  });

  describe("Server-Side Logging vs Response Return Acceptance Criteria", () => {
    it("does not flag logging an error without returning it to client", () => {
      const serverCode = `
        import { logger } from "@/lib/logger";

        export async function handleRequest(req, res) {
          try {
            await doDatabaseOperation();
          } catch (err: any) {
            console.error(err.stack);
            logger.error("Database operation failed", { error: err, stack: err.stack });
            return res.status(500).json({
              error: "An unexpected error occurred",
              incidentId: "inc_12345"
            });
          }
        }
      `;
      const findings = scanSourceForErrorStackAndDebug(serverCode, "src/api/handler.ts");
      expect(findings.length).toBe(0);
    });

    it("does not flag Python logger.exception() or traceback.print_exc()", () => {
      const pyCode = `
        import logging
        import traceback
        from flask import jsonify

        logger = logging.getLogger(__name__)

        def execute():
            try:
                run_task()
            except Exception as e:
                traceback.print_exc()
                logger.exception("Task failed: %s", e)
                return jsonify({"status": "error", "error_id": "err_abc"}), 500
      `;
      const findings = scanSourceForErrorStackAndDebug(pyCode, "services/tasks.py");
      expect(findings.length).toBe(0);
    });
  });

  describe("File Skipping (Test Files and Development Scripts)", () => {
    it("skips test files and obvious development scripts", () => {
      const vulnSnippet = `
        app.run(debug=True)
        res.status(500).send(err.stack)
        DEBUG = True
      `;

      expect(isTestOrDevelopmentFile("tests/test_api.py")).toBe(true);
      expect(isTestOrDevelopmentFile("src/server.test.ts")).toBe(true);
      expect(isTestOrDevelopmentFile("src/server.spec.ts")).toBe(true);
      expect(isTestOrDevelopmentFile("fixtures/sample.py")).toBe(true);
      expect(isTestOrDevelopmentFile("scripts/seed.ts")).toBe(true);
      expect(isTestOrDevelopmentFile("webpack.config.js")).toBe(true);
      expect(isTestOrDevelopmentFile("vite.config.ts")).toBe(true);
      expect(isTestOrDevelopmentFile("dev-server.ts")).toBe(true);
      expect(isTestOrDevelopmentFile("manage.py")).toBe(true);

      // Scans return empty for test/dev files
      expect(scanSourceForErrorStackAndDebug(vulnSnippet, "src/api.test.ts").length).toBe(0);
      expect(scanSourceForErrorStackAndDebug(vulnSnippet, "tests/test_server.py").length).toBe(0);
      expect(scanSourceForErrorStackAndDebug(vulnSnippet, "scripts/dev.ts").length).toBe(0);
      expect(scanSourceForErrorStackAndDebug(vulnSnippet, "manage.py").length).toBe(0);
    });
  });

  describe("Repository Configuration & Disabling via .secureflow.json", () => {
    const vulnExpress = readFixture("error-exposure-express.vulnerable.ts");

    it("runs by default when no configuration disables it", () => {
      const file: FileChange = {
        filename: "src/server.ts",
        patch: makeUnifiedPatch("src/server.ts", vulnExpress),
      };
      const findings = runErrorStackDebugRules([file]);
      expect(findings.length).toBeGreaterThan(0);
    });

    it("disables specific rule via disabledRules: ['SEC_ERROR_STACK_EXPOSURE']", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          disabledRules: ["SEC_ERROR_STACK_EXPOSURE"],
        }),
      );
      const options = resolveErrorStackDebugRuleOptions(config);
      const file: FileChange = {
        filename: "src/server.ts",
        patch: makeUnifiedPatch("src/server.ts", vulnExpress),
      };
      const findings = runErrorStackDebugRules([file], options);
      expect(findings.some((f) => f.matchedSignatures?.includes("SEC_ERROR_STACK_EXPOSURE"))).toBe(
        false,
      );
    });

    it("disables all error stack & debug rules via top-level errorStackDebug: false", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          errorStackDebug: false,
        }),
      );
      const options = resolveErrorStackDebugRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/server.ts",
        patch: makeUnifiedPatch("src/server.ts", vulnExpress),
      };
      const findings = runErrorStackDebugRules([file], options);
      expect(findings.length).toBe(0);
    });

    it("disables all rules via disabledRules: ['errorStackDebug']", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          disabledRules: ["errorStackDebug"],
        }),
      );
      const options = resolveErrorStackDebugRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/server.ts",
        patch: makeUnifiedPatch("src/server.ts", vulnExpress),
      };
      const findings = runErrorStackDebugRules([file], options);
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
        "-res.status(500).send(err.stack);",
        "+logger.error('Error occurred', { errorId, stack: err.stack });",
        "+res.status(500).json({ error: 'Internal Server Error', errorId });",
        " return app;",
      ].join("\n");

      const file: FileChange = {
        filename: "src/server.ts",
        patch: patchWithSafeAdded,
      };

      const findings = scanFileWithErrorStackDebugRules(file);
      expect(findings.length).toBe(0);
    });

    it("computes deterministic fingerprint and dynamicFingerprint on findings", () => {
      const vulnExpress = readFixture("error-exposure-express.vulnerable.ts");
      const file: FileChange = {
        filename: "src/server.ts",
        patch: makeUnifiedPatch("src/server.ts", vulnExpress),
      };

      const findings = scanFileWithErrorStackDebugRules(file, { repositoryId: "repo-2164" });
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
