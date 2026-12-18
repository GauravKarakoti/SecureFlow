import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import {
  scanSourceForSsrf,
  scanFileWithSsrfRules,
  runSsrfSecurityRules,
  SSRF_RULE_IDS,
} from "./ssrf-rules";
import { parseSecureFlowConfig, resolveSsrfRuleOptions } from "@/lib/scanner/gate-config";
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

describe("Server-Side Request Forgery (SSRF) Rules (#2162)", () => {
  describe("JavaScript / TypeScript Fixtures (Vulnerable vs Safe)", () => {
    const vulnJs = readFixture("ssrf-javascript.vulnerable.ts");
    const safeJs = readFixture("ssrf-javascript.safe.ts");

    it("flags unvalidated HTTP client calls in JavaScript/TypeScript with sink call and line number", () => {
      const findings = scanSourceForSsrf(vulnJs, "src/proxy.ts");
      expect(findings.length).toBeGreaterThanOrEqual(4);

      for (const f of findings) {
        expect(f.ruleId).toBe(SSRF_RULE_IDS.SSRF);
        expect(f.cwe).toBe("CWE-918");
        expect(f.severity).toBe("HIGH");
        expect(f.type).toBe("Server-Side Request Forgery");
        expect(f.sinkCall).toBeDefined();
        expect(f.sinkCall.length).toBeGreaterThan(0);
        expect(f.sourceVariable).toBeDefined();
        expect(f.lineStart).toBeGreaterThan(0);
        expect(f.description).toContain(f.sinkCall);
        expect(f.description).toContain(`line ${f.lineStart}`);
        expect(f.remediation).toContain("allowlist");
        expect(f.remediation).toContain("private");
      }

      // Check specific sinks detected
      expect(findings.some((f) => f.sinkCall.includes("axios.get"))).toBe(true);
      expect(findings.some((f) => f.sinkCall.includes("fetch"))).toBe(true);
      expect(findings.some((f) => f.sinkCall.includes("http.get"))).toBe(true);
      expect(findings.some((f) => f.sinkCall.includes("axios.post"))).toBe(true);
    });

    it("passes all safe JavaScript/TypeScript samples without findings", () => {
      const findings = scanSourceForSsrf(safeJs, "src/proxy.ts");
      expect(findings.length).toBe(0);
    });
  });

  describe("Python Fixtures (Vulnerable vs Safe)", () => {
    const vulnPy = readFixture("ssrf-python.vulnerable.py");
    const safePy = readFixture("ssrf-python.safe.py");

    it("flags unvalidated HTTP client calls in Python with sink call, likely source variable, and line", () => {
      const findings = scanSourceForSsrf(vulnPy, "app/proxy.py");
      expect(findings.length).toBeGreaterThanOrEqual(4);

      for (const f of findings) {
        expect(f.ruleId).toBe(SSRF_RULE_IDS.SSRF);
        expect(f.cwe).toBe("CWE-918");
        expect(f.severity).toBe("HIGH");
        expect(f.sinkCall).toBeDefined();
        expect(f.sourceVariable).toBeDefined();
        expect(f.lineStart).toBeGreaterThan(0);
        expect(f.description).toContain(f.sinkCall);
        expect(f.description).toContain(`line ${f.lineStart}`);
      }

      // Check specific sinks detected
      expect(findings.some((f) => f.sinkCall.includes("requests.get"))).toBe(true);
      expect(findings.some((f) => f.sinkCall.includes("requests.post"))).toBe(true);
      expect(findings.some((f) => f.sinkCall.includes("client.get"))).toBe(true);
      expect(findings.some((f) => f.sinkCall.includes("urllib.request.urlopen"))).toBe(true);
    });

    it("passes all safe Python samples (constant, allowlist, private IP check)", () => {
      const findings = scanSourceForSsrf(safePy, "app/proxy.py");
      expect(findings.length).toBe(0);
    });
  });

  describe("Java / Spring Fixtures (Vulnerable vs Safe)", () => {
    const vulnSpring = readFixture("ssrf-spring.vulnerable.java");
    const safeSpring = readFixture("ssrf-spring.safe.java");

    it("flags unvalidated RestTemplate, WebClient, and URL.openConnection calls in Java", () => {
      const findings = scanSourceForSsrf(
        vulnSpring,
        "src/main/java/com/example/proxy/controller/ProxyController.java",
      );
      expect(findings.length).toBeGreaterThanOrEqual(4);

      for (const f of findings) {
        expect(f.ruleId).toBe(SSRF_RULE_IDS.SSRF);
        expect(f.cwe).toBe("CWE-918");
        expect(f.severity).toBe("HIGH");
      }

      expect(findings.some((f) => f.sinkCall.includes("RestTemplate.getForObject"))).toBe(true);
      expect(findings.some((f) => f.sinkCall.includes("RestTemplate.postForObject"))).toBe(true);
      expect(findings.some((f) => f.sinkCall.includes("HttpClient.uri"))).toBe(true);
      expect(findings.some((f) => f.sinkCall.includes("URL.openConnection"))).toBe(true);
    });

    it("passes safe Java / Spring samples (constant, allowlist, InetAddress private check)", () => {
      const findings = scanSourceForSsrf(
        safeSpring,
        "src/main/java/com/example/proxy/controller/SafeProxyController.java",
      );
      expect(findings.length).toBe(0);
    });

    it("respects rules.ssrf: false and disabledRules on Java files", () => {
      const config = parseSecureFlowConfig(JSON.stringify({ rules: { ssrf: false } }));
      const options = resolveSsrfRuleOptions(config);
      const file: FileChange = {
        filename: "ProxyController.java",
        patch: makeUnifiedPatch("ProxyController.java", vulnSpring),
      };
      expect(runSsrfSecurityRules([file], options)).toEqual([]);
      expect(runSsrfSecurityRules([file], { disabledRules: ["SEC_SSRF"] })).toEqual([]);
    });
  });

  describe("Go (net/http) Fixtures (Vulnerable vs Safe)", () => {
    const vulnGo = readFixture("ssrf-go.vulnerable.go");
    const safeGo = readFixture("ssrf-go.safe.go");

    it("flags unvalidated http.Get, http.NewRequestWithContext, and http.Head calls in Go", () => {
      const findings = scanSourceForSsrf(vulnGo, "internal/proxy/fetch.go");
      expect(findings.length).toBeGreaterThanOrEqual(3);

      for (const f of findings) {
        expect(f.ruleId).toBe(SSRF_RULE_IDS.SSRF);
        expect(f.cwe).toBe("CWE-918");
        expect(f.severity).toBe("HIGH");
      }

      expect(findings.some((f) => f.sinkCall.includes("http.Get"))).toBe(true);
      expect(findings.some((f) => f.sinkCall.includes("http.NewRequestWithContext"))).toBe(true);
      expect(findings.some((f) => f.sinkCall.includes("http.Head"))).toBe(true);
    });

    it("passes safe Go samples (constant URL, allowlist, net.ParseIP private IP check)", () => {
      const findings = scanSourceForSsrf(safeGo, "internal/proxy/fetch.go");
      expect(findings.length).toBe(0);
    });

    it("does not scan go.mod manifests as Go source code", () => {
      expect(scanSourceForSsrf('require "net/http"', "go.mod")).toEqual([]);
    });
  });

  describe("Constant URLs are Not Flagged", () => {
    it("ignores calls with string literal constant URLs", () => {
      const jsCode = `
        const a = await fetch("https://api.github.com/repos");
        const b = await axios.get("https://api.stripe.com/v1/health");
        const c = http.get("http://127.0.0.1:3000/health", cb);
      `;
      expect(scanSourceForSsrf(jsCode, "client.ts")).toEqual([]);

      const pyCode = `
        r1 = requests.get("https://api.github.com/events")
        r2 = httpx.get("https://auth.company.com/oauth")
        r3 = urllib.request.urlopen("https://cdn.example.com/logo.png")
      `;
      expect(scanSourceForSsrf(pyCode, "client.py")).toEqual([]);
    });

    it("ignores calls with fixed-origin template literals and f-strings", () => {
      const jsCode = `
        const userId = req.params.id;
        const res1 = await fetch(\`https://api.example.com/v1/users/\${userId}\`);
        const res2 = await axios.get(\`https://internal.corp/data/\${userId}/profile\`);
        const res3 = await axios.get(\`/api/local/\${userId}\`);
      `;
      expect(scanSourceForSsrf(jsCode, "client.ts")).toEqual([]);

      const pyCode = `
        user_id = request.args.get("id")
        r1 = requests.get(f"https://api.example.com/v1/users/{user_id}")
        r2 = httpx.get(f"/local/path/{user_id}")
      `;
      expect(scanSourceForSsrf(pyCode, "client.py")).toEqual([]);
    });

    it("ignores comments and imports mentioning HTTP client sinks", () => {
      const code = `
        // const res = await fetch(req.query.url);
        /*
         * axios.get(req.body.webhook);
         */
        # requests.get(request.args.get("url"))
        import requests
        import axios from "axios";
      `;
      expect(scanSourceForSsrf(code, "index.ts")).toEqual([]);
      expect(scanSourceForSsrf(code, "index.py")).toEqual([]);
    });
  });

  describe("Repository Configuration & Disabling via .secureflow.json", () => {
    const vulnJs = readFixture("ssrf-javascript.vulnerable.ts");

    it("runs by default when no configuration disables it", () => {
      const file: FileChange = {
        filename: "src/proxy.ts",
        patch: makeUnifiedPatch("src/proxy.ts", vulnJs),
      };
      const findings = runSsrfSecurityRules([file]);
      expect(findings.length).toBeGreaterThan(0);
    });

    it("can be disabled via disabledRules: ['SEC_SSRF'] in .secureflow.json", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          disabledRules: ["SEC_SSRF"],
        }),
      );
      const options = resolveSsrfRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/proxy.ts",
        patch: makeUnifiedPatch("src/proxy.ts", vulnJs),
      };
      const findings = runSsrfSecurityRules([file], options);
      expect(findings.length).toBe(0);
    });

    it("can be disabled via rules.disabledRules: ['SEC_SSRF'] in .secureflow.json", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          rules: {
            disabledRules: ["SEC_SSRF"],
          },
        }),
      );
      const options = resolveSsrfRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/proxy.ts",
        patch: makeUnifiedPatch("src/proxy.ts", vulnJs),
      };
      const findings = runSsrfSecurityRules([file], options);
      expect(findings.length).toBe(0);
    });

    it("can be disabled via rules.ssrf: false in .secureflow.json", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          rules: {
            ssrf: false,
          },
        }),
      );
      const options = resolveSsrfRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/proxy.ts",
        patch: makeUnifiedPatch("src/proxy.ts", vulnJs),
      };
      const findings = runSsrfSecurityRules([file], options);
      expect(findings.length).toBe(0);
    });

    it("can be disabled via top-level ssrf: false in .secureflow.json", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          ssrf: false,
        }),
      );
      const options = resolveSsrfRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/proxy.ts",
        patch: makeUnifiedPatch("src/proxy.ts", vulnJs),
      };
      const findings = runSsrfSecurityRules([file], options);
      expect(findings.length).toBe(0);
    });

    it("can be disabled via rules: { ssrf: { enabled: false } } in .secureflow.json", () => {
      const config = parseSecureFlowConfig(
        JSON.stringify({
          rules: {
            ssrf: {
              enabled: false,
            },
          },
        }),
      );
      const options = resolveSsrfRuleOptions(config);
      expect(options.enabled).toBe(false);

      const file: FileChange = {
        filename: "src/proxy.ts",
        patch: makeUnifiedPatch("src/proxy.ts", vulnJs),
      };
      const findings = runSsrfSecurityRules([file], options);
      expect(findings.length).toBe(0);
    });
  });

  describe("Diff Mode and Fingerprints", () => {
    it("only flags added lines and ignores unchanged context lines", () => {
      const patchWithRemovedAndContext = [
        "--- a/src/fetcher.ts",
        "+++ b/src/fetcher.ts",
        "@@ -1,5 +1,6 @@",
        " const target = req.body.url;",
        "-await axios.get(target);",
        "+await axios.get('https://api.example.com/safe');",
        " return;",
      ].join("\n");

      const file: FileChange = {
        filename: "src/fetcher.ts",
        patch: patchWithRemovedAndContext,
      };

      const findings = scanFileWithSsrfRules(file);
      // Added line is a safe constant URL
      expect(findings.length).toBe(0);
    });

    it("computes deterministic fingerprint and dynamicFingerprint on findings", () => {
      const vulnPy = readFixture("ssrf-python.vulnerable.py");
      const file: FileChange = {
        filename: "app/proxy.py",
        patch: makeUnifiedPatch("app/proxy.py", vulnPy),
      };

      const findings = scanFileWithSsrfRules(file, { repositoryId: "repo-456" });
      expect(findings.length).toBeGreaterThan(0);

      for (const f of findings) {
        expect(f.fingerprint).toBeDefined();
        expect(typeof f.fingerprint).toBe("string");
        expect(f.fingerprint?.length).toBe(64);

        expect(f.dynamicFingerprint).toBeDefined();
        expect(typeof f.dynamicFingerprint).toBe("string");
        expect(f.dynamicFingerprint?.length).toBe(64);

        expect(f.matchedSignatures).toEqual([SSRF_RULE_IDS.SSRF]);
      }
    });
  });
});
