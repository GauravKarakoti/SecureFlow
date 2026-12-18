import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, afterEach } from "vitest";
import { buildDiagnosticSpec, buildHoverMarkdownText, shouldAutoScanOnSave } from "./diagnostics";
import { isPathIgnored, loadWorkspacePolicyConfig } from "./config";
import { CLI_INSTALL_MESSAGE, parseCliJsonOutput, runCliScan } from "./cli-runner";

const tempDirs: string[] = [];

function makeTempWorkspace(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-vscode-test-"));
  tempDirs.push(dir);
  return dir;
}

describe("SecureFlow VS Code Extension (#2835)", () => {
  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  describe("Diagnostic line mapping & hover explanations", () => {
    it("maps 1-based CLI lines to exact 0-based VS Code diagnostic ranges and builds hover explanation + fix", () => {
      const ws = makeTempWorkspace();
      const cliJson = JSON.stringify([
        {
          path: "src/auth.ts",
          violations: [
            {
              line: 14,
              text: "console.log(apiKey)",
              reason: "Sensitive identifier apiKey logged to console",
              severity: "CRITICAL",
              ruleId: "console-secret-logging",
              guidance: "Remove console.log(apiKey) or redact the value before logging.",
              helpUrl: "https://secureflow-docs.netlify.app/policies/prevent-pii-logging",
            },
          ],
        },
      ]);

      const findings = parseCliJsonOutput(cliJson, ws);
      expect(findings).toHaveLength(1);
      const finding = findings[0]!;
      expect(finding.line).toBe(14);
      expect(finding.filePath).toBe(path.resolve(ws, "src/auth.ts"));

      const diag = buildDiagnosticSpec(finding);
      expect(diag.range.startLine).toBe(13); // 0-based line 13 === 1-based line 14
      expect(diag.range.endLine).toBe(13);
      expect(diag.severity).toBe(0); // Error
      expect(diag.source).toBe("SecureFlow");
      expect(diag.code).toBe("console-secret-logging");

      const hoverMd = buildHoverMarkdownText([finding]);
      expect(hoverMd).toContain("Explanation:");
      expect(hoverMd).toContain("Sensitive identifier apiKey logged to console");
      expect(hoverMd).toContain("Suggested Fix:");
      expect(hoverMd).toContain("Remove console.log(apiKey) or redact the value before logging.");
      expect(hoverMd).toContain("Documentation");
    });
  });

  describe("Scan mode settings", () => {
    it("enables save scanning only when scanMode is onSave", () => {
      expect(shouldAutoScanOnSave("onSave")).toBe(true);
      expect(shouldAutoScanOnSave("onDemand")).toBe(false);
      expect(shouldAutoScanOnSave("off")).toBe(false);
    });
  });

  describe(".secureflow.json & .secureflowignore support", () => {
    it("skips paths matched by .secureflowignore or .secureflow.json and filters disabledRules", async () => {
      const ws = makeTempWorkspace();
      fs.writeFileSync(path.join(ws, ".secureflowignore"), "fixtures/**\n*.mock.ts\n", "utf8");
      fs.writeFileSync(
        path.join(ws, ".secureflow.json"),
        JSON.stringify({
          ignore: ["generated/**"],
          disabledRules: ["SEC_NOISY_RULE"],
        }),
        "utf8",
      );

      const cfg = loadWorkspacePolicyConfig(ws);
      expect(cfg.hasSecureFlowIgnore).toBe(true);
      expect(cfg.hasSecureFlowJson).toBe(true);
      expect(isPathIgnored(path.join(ws, "fixtures/sample.ts"), ws, cfg.ignorePatterns)).toBe(true);
      expect(isPathIgnored(path.join(ws, "generated/client.ts"), ws, cfg.ignorePatterns)).toBe(
        true,
      );
      expect(isPathIgnored(path.join(ws, "src/app.ts"), ws, cfg.ignorePatterns)).toBe(false);

      const ignoredOutcome = await runCliScan({
        cliPath: "secureflow",
        targetPath: path.join(ws, "fixtures/sample.ts"),
        workspaceRoot: ws,
        policyConfig: cfg,
      });
      expect(ignoredOutcome).toEqual({
        ok: false,
        errorType: "IGNORED",
        message: "Skipped file matched .secureflowignore / .secureflow.json ignore rules.",
      });

      const filtered = parseCliJsonOutput(
        JSON.stringify([
          {
            path: "src/app.ts",
            violations: [
              { line: 3, reason: "Disabled rule", ruleId: "SEC_NOISY_RULE", severity: "LOW" },
              {
                line: 7,
                reason: "Active rule",
                ruleId: "console-secret-logging",
                severity: "HIGH",
              },
            ],
          },
        ]),
        ws,
        cfg,
      );
      expect(filtered).toHaveLength(1);
      expect(filtered[0]!.ruleId).toBe("console-secret-logging");
    });
  });

  describe("Missing CLI handling", () => {
    it("returns clear install instructions when secureflow CLI binary is missing (ENOENT)", async () => {
      const ws = makeTempWorkspace();
      const target = path.join(ws, "app.ts");
      fs.writeFileSync(target, "console.log('ok');", "utf8");

      const outcome = await runCliScan({
        cliPath: "nonexistent-secureflow-cli",
        targetPath: target,
        workspaceRoot: ws,
        spawnRunner: async () => ({
          exitCode: null,
          stdout: "",
          stderr: "spawn nonexistent-secureflow-cli ENOENT",
          errorCode: "ENOENT",
        }),
      });

      expect(outcome.ok).toBe(false);
      if (!outcome.ok) {
        expect(outcome.errorType).toBe("CLI_NOT_FOUND");
        expect(outcome.message).toBe(CLI_INSTALL_MESSAGE);
        expect(outcome.message).toContain("npm install -g secureflow-cli");
      }
    });

    it("parses JSON findings even when CLI exits non-zero on threshold failure", async () => {
      const ws = makeTempWorkspace();
      const target = path.join(ws, "app.ts");
      fs.writeFileSync(target, "console.log(token);", "utf8");

      let capturedArgs: string[] = [];
      const outcome = await runCliScan({
        cliPath: "secureflow",
        targetPath: target,
        workspaceRoot: ws,
        spawnRunner: async (_cmd, args) => {
          capturedArgs = args;
          return {
            exitCode: 1,
            stdout: JSON.stringify([
              {
                path: "app.ts",
                violations: [{ line: 1, reason: "token logged", severity: "HIGH" }],
              },
            ]),
            stderr: "",
          };
        },
      });

      expect(capturedArgs).toContain("--format");
      expect(capturedArgs).toContain("json");
      expect(outcome.ok).toBe(true);
      if (outcome.ok) {
        expect(outcome.findings).toHaveLength(1);
        expect(outcome.findings[0]!.line).toBe(1);
      }
    });
  });
});
