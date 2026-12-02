import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  PATH_TRAVERSAL_RULE_IDS,
  runPathTraversalRules,
  scanFileWithPathTraversalRules,
  scanSourceForPathTraversal,
} from "./path-traversal-rules";
import {
  isDefaultGate,
  parseSecureFlowConfig,
  resolvePathTraversalRuleOptions,
} from "@/lib/scanner/gate-config";
import type { FileChange } from "@/lib/armor/scanner";

function readFixture(name: string): string {
  return fs.readFileSync(path.join(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function makeAddedPatchFile(filename: string, content: string): FileChange {
  const lines = content.split("\n");
  const patchBody = lines.map((l) => `+${l}`).join("\n");
  return {
    filename,
    patch: `@@ -0,0 +1,${lines.length} @@\n${patchBody}`,
    content,
  };
}

describe("Path Traversal and Zip Slip security rules (#2133)", () => {
  describe("Node.js (JS/TS) fixtures", () => {
    it("flags path traversal and unsafe archive extraction with sink, source, line, and fix", () => {
      const source = readFixture("path-traversal-node.vulnerable.ts");
      const findings = scanSourceForPathTraversal(source, "src/routes/files.ts");

      const traversalFindings = findings.filter(
        (f) => f.ruleId === PATH_TRAVERSAL_RULE_IDS.PATH_TRAVERSAL,
      );
      const zipSlipFindings = findings.filter((f) => f.ruleId === PATH_TRAVERSAL_RULE_IDS.ZIP_SLIP);

      // readUploadedFileDirect (fs.readFileSync) + serveUserFileByName (res.sendFile)
      expect(traversalFindings.length).toBeGreaterThanOrEqual(2);
      // AdmZip.extractAllTo, tar.extract, unzipper.Extract
      expect(zipSlipFindings.length).toBeGreaterThanOrEqual(3);

      const sinkNames = new Set(findings.map((f) => f.sinkCall));
      expect(sinkNames.has("fs.readFileSync")).toBe(true);
      expect(sinkNames.has("res.sendFile")).toBe(true);
      expect(sinkNames.has("extractAllTo")).toBe(true);
      expect(sinkNames.has("tar.extract")).toBe(true);
      expect(sinkNames.has("unzipper.Extract")).toBe(true);

      for (const finding of findings) {
        expect(finding.lineStart).toBeGreaterThan(0);
        expect(finding.sinkCall.length).toBeGreaterThan(0);
        expect(finding.sourceVariable.length).toBeGreaterThan(0);
        expect(finding.description).toContain(finding.sinkCall);
        expect(finding.description).toContain(String(finding.lineStart));
        expect(finding.oneLineFix.length).toBeGreaterThan(15);
      }
    });

    it("does not flag constant paths, validated base-directory paths, basename sanitization, or safe tar filters", () => {
      const source = readFixture("path-traversal-node.safe.ts");
      const findings = scanSourceForPathTraversal(source, "src/routes/files-safe.ts");
      expect(findings).toEqual([]);
    });
  });

  describe("Python fixtures", () => {
    it("flags open/send_file/Path traversal and zipfile/tarfile extractall calls", () => {
      const source = readFixture("path-traversal-python.vulnerable.py");
      const findings = scanSourceForPathTraversal(source, "app/routes/uploads.py");

      const traversalFindings = findings.filter(
        (f) => f.ruleId === PATH_TRAVERSAL_RULE_IDS.PATH_TRAVERSAL,
      );
      const zipSlipFindings = findings.filter((f) => f.ruleId === PATH_TRAVERSAL_RULE_IDS.ZIP_SLIP);

      // open(), send_file(), Path.read_text()
      expect(traversalFindings.length).toBe(3);
      // zipfile extractall(), tarfile extractall()
      expect(zipSlipFindings.length).toBe(2);

      const sinks = new Set(findings.map((f) => f.sinkCall));
      expect(sinks.has("open")).toBe(true);
      expect(sinks.has("send_file")).toBe(true);
      expect(sinks.has("Path.read_text")).toBe(true);
      expect(sinks.has("extractall")).toBe(true);

      for (const finding of findings) {
        expect(finding.description).toContain(finding.sinkCall);
        expect(finding.description).toContain(String(finding.lineStart));
        expect(finding.oneLineFix.length).toBeGreaterThan(15);
      }
    });

    it("does not flag constant paths, realpath/commonpath checks, basename, or PEP 706 filter='data'", () => {
      const source = readFixture("path-traversal-python.safe.py");
      const findings = scanSourceForPathTraversal(source, "app/routes/uploads_safe.py");
      expect(findings).toEqual([]);
    });
  });

  describe("unified diff scanning and repository disabling", () => {
    it("flags only added lines in unified patches with accurate line numbers and sink metadata", () => {
      const patch = [
        "@@ -20,4 +20,5 @@",
        " export function handler(req: any, res: any) {",
        "-  return fs.readFileSync(path.join(__dirname, 'fixed.txt'), 'utf8');",
        "+  return fs.readFileSync(path.join('/var/data', req.query.file as string), 'utf8');",
        " }",
      ].join("\n");

      const findings = scanFileWithPathTraversalRules({
        filename: "src/api/download.ts",
        patch,
      });

      expect(findings).toHaveLength(1);
      expect(findings[0].lineStart).toBe(21);
      expect(findings[0].matchedSignatures).toEqual([PATH_TRAVERSAL_RULE_IDS.PATH_TRAVERSAL]);
      expect(findings[0].description).toContain("fs.readFileSync");
      expect(findings[0].description).toContain("line 21");
    });

    it("supports disabling rules via options or .secureflow.json", () => {
      const vulnContent = readFixture("path-traversal-node.vulnerable.ts");
      const file = makeAddedPatchFile("src/routes/files.ts", vulnContent);

      expect(runPathTraversalRules([file], { enabled: false })).toEqual([]);

      const withoutZipSlip = runPathTraversalRules([file], {
        disabledRules: [PATH_TRAVERSAL_RULE_IDS.ZIP_SLIP],
      });
      expect(withoutZipSlip.length).toBeGreaterThan(0);
      expect(
        withoutZipSlip.every(
          (f) => !f.matchedSignatures?.includes(PATH_TRAVERSAL_RULE_IDS.ZIP_SLIP),
        ),
      ).toBe(true);

      const disabledGate = parseSecureFlowConfig(
        JSON.stringify({ rules: { pathTraversal: false } }),
      );
      expect(isDefaultGate(disabledGate)).toBe(false);
      expect(resolvePathTraversalRuleOptions(disabledGate).enabled).toBe(false);

      const partialDisabledGate = parseSecureFlowConfig(
        JSON.stringify({ rules: { pathTraversal: { disabled: ["SEC_ZIP_SLIP"] } } }),
      );
      const opts = resolvePathTraversalRuleOptions(partialDisabledGate);
      expect(opts.enabled).toBe(true);
      expect(opts.disabledRules).toContain("SEC_ZIP_SLIP");
    });
  });
});
