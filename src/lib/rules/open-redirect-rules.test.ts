import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import {
  scanSourceForOpenRedirect,
  scanFileWithOpenRedirectRules,
  runOpenRedirectRules,
  OPEN_REDIRECT_RULE_IDS,
} from "./open-redirect-rules";
import { parseSecureFlowConfig, resolveOpenRedirectRuleOptions } from "@/lib/scanner/gate-config";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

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

describe("Open Redirect Security Rules (#2161)", () => {
  describe("Express Samples (Vulnerable vs Safe)", () => {
    const vulnExpress = readFixture("open-redirect-express.vulnerable.ts");
    const safeExpress = readFixture("open-redirect-express.safe.ts");

    it("flags unvalidated redirects in Express with HIGH severity, CWE-601, and remediation", () => {
      const findings = scanSourceForOpenRedirect(vulnExpress, "src/routes/auth.ts");
      expect(findings.length).toBeGreaterThanOrEqual(3);

      for (const f of findings) {
        expect(f.ruleId).toBe(OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT);
        expect(f.cwe).toBe("CWE-601");
        expect(f.severity).toBe("HIGH");
        expect(f.type).toBe("Open Redirect");
        expect(f.remediation).toContain("allowlist");
        expect(f.remediation).toContain("relative paths");
      }

      // Check specific vulnerable lines detected
      expect(findings.some((f) => f.snippet.includes("res.redirect(req.query.next"))).toBe(true);
      expect(findings.some((f) => f.snippet.includes("res.redirect(returnUrl)"))).toBe(true);
      expect(findings.some((f) => f.snippet.includes("Response.redirect(target)"))).toBe(true);
    });

    it("passes all safe Express samples without any findings", () => {
      const findings = scanSourceForOpenRedirect(safeExpress, "src/routes/auth.ts");
      expect(findings.length).toBe(0);
    });
  });

  describe("Flask Samples (Vulnerable vs Safe)", () => {
    const vulnFlask = readFixture("open-redirect-flask.vulnerable.py");
    const safeFlask = readFixture("open-redirect-flask.safe.py");

    it("flags unvalidated redirects in Flask", () => {
      const findings = scanSourceForOpenRedirect(vulnFlask, "app/routes.py");
      expect(findings.length).toBeGreaterThanOrEqual(3);

      for (const f of findings) {
        expect(f.ruleId).toBe(OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT);
        expect(f.cwe).toBe("CWE-601");
        expect(f.severity).toBe("HIGH");
      }

      expect(findings.some((f) => f.snippet.includes("redirect(request.args.get"))).toBe(true);
      expect(findings.some((f) => f.snippet.includes("redirect(target)"))).toBe(true);
      expect(findings.some((f) => f.snippet.includes("flask.redirect(url)"))).toBe(true);
    });

    it("passes all safe Flask samples (constant, is_safe_url, relative path, ALLOWED_HOSTS)", () => {
      const findings = scanSourceForOpenRedirect(safeFlask, "app/routes.py");
      expect(findings.length).toBe(0);
    });
  });

  describe("Django Samples (Vulnerable vs Safe)", () => {
    const vulnDjango = readFixture("open-redirect-django.vulnerable.py");
    const safeDjango = readFixture("open-redirect-django.safe.py");

    it("flags unvalidated redirects in Django HttpResponseRedirect and redirect()", () => {
      const findings = scanSourceForOpenRedirect(vulnDjango, "accounts/views.py");
      expect(findings.length).toBeGreaterThanOrEqual(3);

      for (const f of findings) {
        expect(f.ruleId).toBe(OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT);
        expect(f.cwe).toBe("CWE-601");
        expect(f.severity).toBe("HIGH");
      }

      expect(findings.some((f) => f.snippet.includes("HttpResponseRedirect(request.GET.get"))).toBe(
        true,
      );
      expect(findings.some((f) => f.snippet.includes("HttpResponseRedirect(return_url)"))).toBe(
        true,
      );
      expect(findings.some((f) => f.snippet.includes("redirect(target)"))).toBe(true);
    });

    it("passes all safe Django samples (url_has_allowed_host_and_scheme, relative path)", () => {
      const findings = scanSourceForOpenRedirect(safeDjango, "accounts/views.py");
      expect(findings.length).toBe(0);
    });
  });

  describe("FastAPI Samples (Vulnerable vs Safe)", () => {
    const vulnFastAPI = readFixture("open-redirect-fastapi.vulnerable.py");
    const safeFastAPI = readFixture("open-redirect-fastapi.safe.py");

    it("flags unvalidated redirects in FastAPI RedirectResponse", () => {
      const findings = scanSourceForOpenRedirect(vulnFastAPI, "api/endpoints.py");
      expect(findings.length).toBeGreaterThanOrEqual(3);

      for (const f of findings) {
        expect(f.ruleId).toBe(OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT);
        expect(f.cwe).toBe("CWE-601");
        expect(f.severity).toBe("HIGH");
      }

      expect(findings.some((f) => f.snippet.includes("RedirectResponse(url=next)"))).toBe(true);
      expect(findings.some((f) => f.snippet.includes("RedirectResponse(target)"))).toBe(true);
      expect(findings.some((f) => f.snippet.includes("RedirectResponse(return_url)"))).toBe(true);
    });

    it("passes all safe FastAPI samples (constant, relative path, ALLOWED_DOMAINS)", () => {
      const findings = scanSourceForOpenRedirect(safeFastAPI, "api/endpoints.py");
      expect(findings.length).toBe(0);
    });
  });

  describe("Java / Spring Samples (Vulnerable vs Safe)", () => {
    const vulnSpring = readFixture("open-redirect-spring.vulnerable.java");
    const safeSpring = readFixture("open-redirect-spring.safe.java");

    it("flags unvalidated Spring and Servlet redirects in Java", () => {
      const findings = scanSourceForOpenRedirect(
        vulnSpring,
        "src/main/java/com/example/auth/controller/RedirectController.java",
      );
      expect(findings.length).toBeGreaterThanOrEqual(4);

      for (const f of findings) {
        expect(f.ruleId).toBe(OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT);
        expect(f.cwe).toBe("CWE-601");
        expect(f.severity).toBe("HIGH");
      }

      expect(findings.some((f) => f.snippet.includes('return "redirect:" + next'))).toBe(true);
      expect(findings.some((f) => f.snippet.includes("new RedirectView(redirectUrl)"))).toBe(true);
      expect(findings.some((f) => f.snippet.includes("sendRedirect"))).toBe(true);
      expect(findings.some((f) => f.snippet.includes("new ModelAndView"))).toBe(true);
    });

    it("passes safe Java / Spring samples (constant, relative path check, allowlist)", () => {
      const findings = scanSourceForOpenRedirect(
        safeSpring,
        "src/main/java/com/example/auth/controller/SafeRedirectController.java",
      );
      expect(findings.length).toBe(0);
    });

    it("respects disabledRules and openRedirect: false options on Java files", () => {
      const config = parseSecureFlowConfig(JSON.stringify({ rules: { openRedirect: false } }));
      const options = resolveOpenRedirectRuleOptions(config);
      const file: FileChange = {
        filename: "RedirectController.java",
        patch: makeUnifiedPatch("RedirectController.java", vulnSpring),
      };
      expect(runOpenRedirectRules([file], options)).toEqual([]);
      expect(runOpenRedirectRules([file], { disabledRules: ["SEC_OPEN_REDIRECT"] })).toEqual([]);
    });
  });

  describe("Go (net/http & Gin) Samples (Vulnerable vs Safe)", () => {
    const vulnGo = readFixture("open-redirect-go.vulnerable.go");
    const safeGo = readFixture("open-redirect-go.safe.go");

    it("flags unvalidated http.Redirect and Gin c.Redirect calls in Go", () => {
      const findings = scanSourceForOpenRedirect(vulnGo, "internal/handlers/redirect.go");
      expect(findings.length).toBeGreaterThanOrEqual(3);

      for (const f of findings) {
        expect(f.ruleId).toBe(OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT);
        expect(f.cwe).toBe("CWE-601");
        expect(f.severity).toBe("HIGH");
      }

      expect(findings.some((f) => f.snippet.includes("http.Redirect"))).toBe(true);
      expect(findings.some((f) => f.snippet.includes("c.Redirect"))).toBe(true);
    });

    it("passes safe Go samples (constant, relative path guard, url.Parse allowlist)", () => {
      const findings = scanSourceForOpenRedirect(safeGo, "internal/handlers/redirect.go");
      expect(findings.length).toBe(0);
    });

    it("respects openRedirect: false on Go files", () => {
      const config = parseSecureFlowConfig(JSON.stringify({ openRedirect: false }));
      const options = resolveOpenRedirectRuleOptions(config);
      const file: FileChange = {
        filename: "internal/handlers/redirect.go",
        patch: makeUnifiedPatch("internal/handlers/redirect.go", vulnGo),
      };
      expect(runOpenRedirectRules([file], options)).toEqual([]);
    });
  });

  describe("Constants and Validated Values are Not Flagged", () => {
    it("ignores hardcoded string literals and numeric status codes", () => {
      const code = `
        res.redirect('/dashboard');
        res.redirect(302, '/login');
        Response.redirect('https://corp.company.com/auth');
        return redirect('/home')
        return HttpResponseRedirect('/account/')
        return RedirectResponse(url='/docs')
      `;
      expect(scanSourceForOpenRedirect(code, "server.ts")).toEqual([]);
      expect(scanSourceForOpenRedirect(code, "views.py")).toEqual([]);
    });

    it("ignores template strings with fixed single slash relative paths", () => {
      const code = `
        const userId = req.params.id;
        res.redirect(\`/users/\${userId}\`);
        res.redirect(\`/profile/\${userId}/settings\`);
      `;
      expect(scanSourceForOpenRedirect(code, "server.ts")).toEqual([]);
    });

    it("ignores redirects when guarded by allowlist or relative path check", () => {
      const code = `
        const target = req.query.next;
        if (target && target.startsWith('/') && !target.startsWith('//')) {
          res.redirect(target);
        }
      `;
      expect(scanSourceForOpenRedirect(code, "server.ts")).toEqual([]);
    });

    it("ignores comments and imports mentioning redirects", () => {
      const code = `
        // res.redirect(req.query.next);
        /*
         * res.redirect(req.query.redirect);
         */
        # return redirect(request.args.get('next'))
        from django.shortcuts import redirect
        import { redirect } from "next/navigation";
      `;
      expect(scanSourceForOpenRedirect(code, "server.ts")).toEqual([]);
      expect(scanSourceForOpenRedirect(code, "server.py")).toEqual([]);
    });
  });

  describe("Repository Configuration & Disabling via .secureflow.json", () => {
    const vulnExpress = readFixture("open-redirect-express.vulnerable.ts");

    it("runs by default when no configuration disables it", () => {
      const file: FileChange = {
        filename: "src/routes/auth.ts",
        patch: makeUnifiedPatch("src/routes/auth.ts", vulnExpress),
      };
      const findings = runOpenRedirectRules([file]);
      expect(findings.length).toBeGreaterThan(0);
    });

    it("can be disabled via disabledRules: ['SEC_OPEN_REDIRECT'] in .secureflow.json", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          disabledRules: ["SEC_OPEN_REDIRECT"],
        }),
      );
      const options = resolveOpenRedirectRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/routes/auth.ts",
        patch: makeUnifiedPatch("src/routes/auth.ts", vulnExpress),
      };
      const findings = runOpenRedirectRules([file], options);
      expect(findings.length).toBe(0);
    });

    it("can be disabled via rules.disabledRules: ['SEC_OPEN_REDIRECT'] in .secureflow.json", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          rules: {
            disabledRules: ["SEC_OPEN_REDIRECT"],
          },
        }),
      );
      const options = resolveOpenRedirectRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/routes/auth.ts",
        patch: makeUnifiedPatch("src/routes/auth.ts", vulnExpress),
      };
      const findings = runOpenRedirectRules([file], options);
      expect(findings.length).toBe(0);
    });

    it("can be disabled via rules.openRedirect: false in .secureflow.json", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          rules: {
            openRedirect: false,
          },
        }),
      );
      const options = resolveOpenRedirectRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/routes/auth.ts",
        patch: makeUnifiedPatch("src/routes/auth.ts", vulnExpress),
      };
      const findings = runOpenRedirectRules([file], options);
      expect(findings.length).toBe(0);
    });

    it("can be disabled via top-level openRedirect: false in .secureflow.json", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          openRedirect: false,
        }),
      );
      const options = resolveOpenRedirectRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/routes/auth.ts",
        patch: makeUnifiedPatch("src/routes/auth.ts", vulnExpress),
      };
      const findings = runOpenRedirectRules([file], options);
      expect(findings.length).toBe(0);
    });

    it("can be disabled via rules: { openRedirect: { enabled: false } } in .secureflow.json", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          rules: {
            openRedirect: {
              enabled: false,
            },
          },
        }),
      );
      const options = resolveOpenRedirectRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/routes/auth.ts",
        patch: makeUnifiedPatch("src/routes/auth.ts", vulnExpress),
      };
      const findings = runOpenRedirectRules([file], options);
      expect(findings.length).toBe(0);
    });
  });

  describe("Diff Mode and Fingerprints", () => {
    it("only flags added lines and ignores unchanged context lines", () => {
      const patchWithRemovedAndContext = [
        "--- a/src/auth.ts",
        "+++ b/src/auth.ts",
        "@@ -1,5 +1,6 @@",
        " const target = req.query.next;",
        "-res.redirect(target);",
        "+res.redirect('/safe-landing');",
        " return;",
      ].join("\n");

      const file: FileChange = {
        filename: "src/auth.ts",
        patch: patchWithRemovedAndContext,
      };

      const findings = scanFileWithOpenRedirectRules(file);
      // The newly added line is a safe constant redirect
      expect(findings.length).toBe(0);
    });

    it("computes deterministic fingerprint and dynamicFingerprint on findings", () => {
      const vulnFlask = readFixture("open-redirect-flask.vulnerable.py");
      const file: FileChange = {
        filename: "app/routes.py",
        patch: makeUnifiedPatch("app/routes.py", vulnFlask),
      };

      const findings = scanFileWithOpenRedirectRules(file, { repositoryId: "repo-123" });
      expect(findings.length).toBeGreaterThan(0);

      for (const f of findings) {
        expect(f.fingerprint).toBeDefined();
        expect(typeof f.fingerprint).toBe("string");
        expect(f.fingerprint?.length).toBe(64);

        expect(f.dynamicFingerprint).toBeDefined();
        expect(typeof f.dynamicFingerprint).toBe("string");
        expect(f.dynamicFingerprint?.length).toBe(64);

        expect(f.matchedSignatures).toEqual([OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT]);
      }
    });
  });
});
