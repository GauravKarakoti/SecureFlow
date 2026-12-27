import { describe, expect, it } from "vitest";
import { FRAMEWORK_PRESET_IDS } from "@/lib/policies/presets";
import type { FileChange } from "@/lib/armor/scanner";
import { HELPER_CONTEXT_RULE_IDS, runHelperContextSecurityRules } from "./helper-context-rules";
import { runAllRegisteredRules } from "./registry";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

describe("Helper Context Sink Detection Rules (#3276)", () => {
  it("detects OS command injection hidden behind a relative helper function and points to the changed line", () => {
    const relatedFiles = {
      "src/lib/shell.ts": [
        'import { execSync } from "node:child_process";',
        "",
        "export function runExportCli(formatArg: string) {",
        "  return execSync(`report-gen --format=${formatArg}`);",
        "}",
      ].join("\n"),
    };

    const changedFile: FileChange = {
      filename: "src/routes/report.ts",
      patch: [
        "@@ -1,2 +1,4 @@",
        ' import { runExportCli } from "../lib/shell";',
        "+const format = req.query.format;",
        "+const output = runExportCli(format);",
      ].join("\n"),
    };

    const findings = runHelperContextSecurityRules([changedFile], {
      repositoryId: "repo-1",
      relatedFiles,
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      type: "Command Injection",
      severity: "CRITICAL",
      cwe: "CWE-78",
      fileLocation: "src/routes/report.ts",
      lineStart: 3,
      lineEnd: 3,
      matchedSignatures: [HELPER_CONTEXT_RULE_IDS.COMMAND_INJECTION],
    });
    expect(findings[0]?.description).toContain("runExportCli()");
  });

  it("detects SQL injection hidden behind 2-hop relative helper calls", () => {
    const relatedFiles = {
      "src/services/user-service.ts": [
        'import { runRawUserQuery } from "../db/raw";',
        "",
        "export function fetchUserByHandle(handle: string) {",
        "  return runRawUserQuery(handle);",
        "}",
      ].join("\n"),
      "src/db/raw.ts": [
        "export function runRawUserQuery(userHandle: string) {",
        "  return db.query(`SELECT * FROM users WHERE handle = '${userHandle}'`);",
        "}",
      ].join("\n"),
    };

    const changedFile: FileChange = {
      filename: "src/handlers/profile.ts",
      patch: [
        "@@ -1,1 +1,3 @@",
        ' import { fetchUserByHandle } from "../services/user-service";',
        "+export async function getProfile(req) {",
        "+  return fetchUserByHandle(req.params.handle);",
        "+}",
      ].join("\n"),
    };

    const findings = runHelperContextSecurityRules([changedFile], {
      repositoryId: "repo-1",
      depth: 2,
      relatedFiles,
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      type: "SQL Injection",
      cwe: "CWE-89",
      fileLocation: "src/handlers/profile.ts",
      lineStart: 3,
      lineEnd: 3,
    });
    expect(findings[0]?.description).toContain("fetchUserByHandle -> runRawUserQuery()");
  });

  it("does not flag safe parameterized helpers, sanitized DOM helpers, or constant-literal calls", () => {
    const relatedFiles = {
      "src/lib/safe-db.ts": [
        "export function findUserSafe(handle: string) {",
        '  return db.query("SELECT * FROM users WHERE handle = $1", [handle]);',
        "}",
      ].join("\n"),
      "src/lib/safe-html.ts": [
        "export function renderBioSafe(el: HTMLElement, bio: string) {",
        "  el.innerHTML = DOMPurify.sanitize(bio);",
        "}",
      ].join("\n"),
      "src/lib/shell.ts": [
        'import { execSync } from "node:child_process";',
        "export function runTool(mode: string) {",
        "  return execSync(`tool --mode=${mode}`);",
        "}",
      ].join("\n"),
    };

    const changedFile: FileChange = {
      filename: "src/routes/safe.ts",
      patch: [
        "@@ -1,3 +1,6 @@",
        ' import { findUserSafe } from "../lib/safe-db";',
        ' import { renderBioSafe } from "../lib/safe-html";',
        ' import { runTool } from "../lib/shell";',
        "+findUserSafe(req.params.handle);",
        "+renderBioSafe(container, req.body.bio);",
        '+runTool("json");',
      ].join("\n"),
    };

    const findings = runHelperContextSecurityRules([changedFile], {
      repositoryId: "repo-1",
      relatedFiles,
    });

    expect(findings).toEqual([]);
  });

  it("respects disabledRules configuration", () => {
    const relatedFiles = {
      "src/lib/eval-helper.ts": `export function runFormula(expr: string) { return eval(expr); }`,
    };
    const changedFile: FileChange = {
      filename: "src/calc.ts",
      patch: `@@ -1,1 +1,2 @@\n import { runFormula } from "./lib/eval-helper";\n+runFormula(req.body.formula);`,
    };

    expect(
      runHelperContextSecurityRules([changedFile], {
        relatedFiles,
        disabledRules: [HELPER_CONTEXT_RULE_IDS.CODE_INJECTION],
      }),
    ).toEqual([]);
  });

  it("produces zero false positives across the full safe code corpus", () => {
    const corpusFiles = buildSafeCorpusFileChanges();
    const helperFindings = runHelperContextSecurityRules(corpusFiles, {
      repositoryId: "safe-corpus",
    });
    expect(helperFindings).toEqual([]);

    const allRegistered = runAllRegisteredRules(corpusFiles, {
      repositoryId: "safe-corpus",
      activePresetIds: FRAMEWORK_PRESET_IDS,
    });
    expect(allRegistered.filter((r) => r.runnerId === "helper-context-rules")).toEqual([]);
  });
});
