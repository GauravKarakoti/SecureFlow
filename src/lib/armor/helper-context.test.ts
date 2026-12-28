import { beforeEach, describe, expect, it, vi } from "vitest";
import { mockCreate } from "../../../__mocks__/groq-sdk";
import {
  extractFunctionDefinitions,
  parseRelativeImports,
  resolveHelperContextForFile,
  resolveRelativeModulePath,
} from "./helper-context";
import { scanner, type FileChange } from "./scanner";

describe("Cross-file JS/TS Helper Context Resolution (#3276)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.unstubAllEnvs();
  });

  it("resolves relative JS/TS imports including index files and .js -> .ts ESM extensions", () => {
    const existing = new Set([
      "src/utils/shell.ts",
      "src/utils/sanitize/index.ts",
      "src/legacy/db.cjs",
    ]);
    const hasFile = (p: string) => existing.has(p);

    expect(resolveRelativeModulePath("src/routes/export.ts", "../utils/shell", hasFile)).toBe(
      "src/utils/shell.ts",
    );
    expect(resolveRelativeModulePath("src/routes/export.ts", "../utils/shell.js", hasFile)).toBe(
      "src/utils/shell.ts",
    );
    expect(resolveRelativeModulePath("src/routes/export.ts", "../utils/sanitize", hasFile)).toBe(
      "src/utils/sanitize/index.ts",
    );
    expect(resolveRelativeModulePath("src/routes/export.ts", "../legacy/db.cjs", hasFile)).toBe(
      "src/legacy/db.cjs",
    );
    // Rejects non-relative packages and path traversal
    expect(resolveRelativeModulePath("src/routes/export.ts", "lodash", hasFile)).toBeNull();
    expect(
      resolveRelativeModulePath("src/routes/export.ts", "../../../etc/passwd", hasFile),
    ).toBeNull();
  });

  it("parses ES named, aliased, default, namespace, and CommonJS relative imports", () => {
    const src = `
import defaultExec, { runCmd as execAlias } from "../lib/exec";
import * as sqlHelpers from "../lib/sql";
const { formatRow: formatDbRow } = require("./fmt");
`;
    const files = new Set(["src/lib/exec.ts", "src/lib/sql.ts", "src/routes/fmt.js"]);
    const bindings = parseRelativeImports(src, "src/routes/app.ts", (p) => files.has(p));

    expect(bindings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          localName: "defaultExec",
          importedName: "default",
          resolvedFile: "src/lib/exec.ts",
        }),
        expect.objectContaining({
          localName: "execAlias",
          importedName: "runCmd",
          resolvedFile: "src/lib/exec.ts",
        }),
        expect.objectContaining({
          localName: "sqlHelpers",
          isNamespace: true,
          resolvedFile: "src/lib/sql.ts",
        }),
        expect.objectContaining({
          localName: "formatDbRow",
          importedName: "formatRow",
          resolvedFile: "src/routes/fmt.js",
        }),
      ]),
    );
  });

  it("extracts only called named definitions (not whole files) across configurable depth", () => {
    const relatedFiles: Record<string, string> = {
      "src/helpers/runner.ts": [
        'import { lowLevelExec } from "./low-level";',
        "",
        "export function unusedHugeHelper() {",
        "  return 'should-not-be-included';",
        "}",
        "",
        "export function runExport(arg: string) {",
        "  return lowLevelExec(arg);",
        "}",
      ].join("\n"),
      "src/helpers/low-level.ts": [
        'import { execSync } from "node:child_process";',
        "",
        "export function lowLevelExec(cmdArg: string) {",
        "  return execSync(`tar -czf out.tgz ${cmdArg}`);",
        "}",
      ].join("\n"),
    };

    const changedFile: FileChange = {
      filename: "src/routes/export.ts",
      patch: [
        "@@ -1,2 +1,4 @@",
        ' import { runExport } from "../helpers/runner";',
        "+const userTarget = req.query.target;",
        "+export const result = runExport(userTarget);",
      ].join("\n"),
    };

    const depthZero = resolveHelperContextForFile(changedFile, [changedFile], {
      depth: 0,
      relatedFiles,
    });
    expect(depthZero.definitions).toHaveLength(0);

    const depthOne = resolveHelperContextForFile(changedFile, [changedFile], {
      depth: 1,
      relatedFiles,
    });
    expect(depthOne.definitions.map((d) => d.symbolName)).toEqual(["runExport"]);
    expect(depthOne.formattedContext).not.toContain("unusedHugeHelper");

    const depthTwo = resolveHelperContextForFile(changedFile, [changedFile], {
      depth: 2,
      relatedFiles,
    });
    expect(depthTwo.definitions.map((d) => d.symbolName)).toEqual(["runExport", "lowLevelExec"]);
    expect(depthTwo.formattedContext).toContain("[UNCHANGED CONTEXT]");
    expect(depthTwo.formattedContext).not.toContain("[CHANGED]");
    expect(depthTwo.formattedContext).not.toContain("unusedHugeHelper");
  });

  it("handles cyclic helper calls safely without infinite recursion", () => {
    const relatedFiles: Record<string, string> = {
      "src/a.ts": `import { fnB } from "./b";\nexport function fnA(x: string) { return fnB(x); }`,
      "src/b.ts": `import { fnA } from "./a";\nexport function fnB(x: string) { return fnA(x); }`,
    };
    const file: FileChange = {
      filename: "src/entry.ts",
      patch: `@@ -1,1 +1,2 @@\n import { fnA } from "./a";\n+fnA(req.query.v);`,
    };

    const res = resolveHelperContextForFile(file, [file], { depth: 5, relatedFiles });
    expect(res.definitions.map((d) => d.symbolName)).toEqual(["fnA", "fnB"]);
  });

  it("redacts secrets in helper bodies and enforces strict token budgets", () => {
    const fakePgUrl = "postgres://admin:SuperSecretPass99@db.example.com:5432/prod";
    const bigComment = "// " + "a".repeat(200);
    const relatedFiles: Record<string, string> = {
      "src/db/helpers.ts": [
        `export function connectHelper(table: string) {`,
        `  const dsn = "${fakePgUrl}";`,
        `  return { dsn, table };`,
        `}`,
        `export function largeHelper(x: string) {`,
        `  ${bigComment}`,
        `  ${bigComment}`,
        `  ${bigComment}`,
        `  return x;`,
        `}`,
      ].join("\n"),
    };

    const file: FileChange = {
      filename: "src/index.ts",
      patch: `@@ -1,1 +1,3 @@\n import { connectHelper, largeHelper } from "./db/helpers";\n+connectHelper("users");\n+largeHelper("ok");`,
    };

    const res = resolveHelperContextForFile(file, [file], {
      maxTokens: 200,
      relatedFiles,
    });

    expect(res.formattedContext).not.toContain("SuperSecretPass99");
    expect(res.formattedContext).toContain("[REDACTED_BY_THE_PROFESSOR]");
    expect(res.estimatedTokens).toBeLessThanOrEqual(200);
    expect(res.truncatedByBudget).toBe(true);
  });

  it("attaches redacted [UNCHANGED CONTEXT] helpers to LLM prompt and discards findings on context lines", async () => {
    const relatedFiles: Record<string, string> = {
      "src/helpers/render.ts": [
        "export function unsafeHtmlRender(val: string) {",
        "  document.body.innerHTML = val;",
        "}",
      ].join("\n"),
    };

    const changedFile: FileChange = {
      filename: "src/page.ts",
      patch: [
        "@@ -1,2 +1,4 @@",
        ' import { unsafeHtmlRender } from "./helpers/render";',
        "+const comment = req.body.comment;",
        "+unsafeHtmlRender(comment);",
      ].join("\n"),
    };

    mockCreate.mockResolvedValueOnce({
      choices: [
        {
          message: {
            content: JSON.stringify({
              findings: [
                {
                  type: "Vulnerability",
                  severity: "HIGH",
                  confidence: "HIGH",
                  description: "XSS triggered via unsafeHtmlRender helper",
                  fileLocation: "src/page.ts",
                  codeSnippet: "unsafeHtmlRender(comment);",
                  lineStart: 3,
                  lineEnd: 3,
                },
                {
                  type: "Vulnerability",
                  severity: "HIGH",
                  confidence: "HIGH",
                  description: "Should be filtered because line 1 is unchanged import context",
                  fileLocation: "src/page.ts",
                  codeSnippet: 'import { unsafeHtmlRender } from "./helpers/render";',
                  lineStart: 1,
                  lineEnd: 1,
                },
              ],
            }),
          },
        },
      ],
    });

    const findings = await scanner.scanPullRequest([changedFile], [], [], [], "repo-1", undefined, {
      helperContextDepth: 2,
      helperContextMaxTokens: 400,
      relatedFiles,
    });

    const promptSent = mockCreate.mock.calls[0]?.[0]?.messages?.[1]?.content as string;
    expect(promptSent).toContain("Helper: unsafeHtmlRender");
    expect(promptSent).toContain("[UNCHANGED CONTEXT]");

    // Changed line 3 is kept (either LLM or deterministic helper rule, deduplicated); unchanged line 1 is excluded
    expect(findings.every((f) => f.lineStart !== 1)).toBe(true);
    expect(findings.some((f) => f.fileLocation === "src/page.ts" && f.lineStart === 3)).toBe(true);
  });

  it("extracts arrow function and function expression definitions accurately", () => {
    const src = [
      "export const buildSql = (table: string, col: string) => {",
      "  return `SELECT * FROM ${table} WHERE id = ${col}`;",
      "};",
      "const inlineArrow = (x: string) => x.trim();",
    ].join("\n");

    const defs = extractFunctionDefinitions(src, "src/sql.ts");
    expect(defs.map((d) => d.symbolName)).toEqual(["buildSql", "inlineArrow"]);
    expect(defs[0]?.params).toEqual(["table", "col"]);
    expect(defs[1]?.params).toEqual(["x"]);
  });

  it("computes accurate line numbers and bodies for LF, CRLF, mixed line endings, empty lines, and EOF without trailing newline", () => {
    const lines = [
      "// header comment",
      "",
      "export function firstHelper(a: string) {",
      "  return a.trim();",
      "}",
      "",
      "export function secondHelper(b: string) {",
      "  const out = b.toUpperCase();",
      "  return out;",
      "}",
      "",
      "export function eofHelper(c: string) {",
      "  return c;",
      "}",
    ];

    const cases: Array<{ name: string; source: string }> = [
      { name: "LF", source: lines.join("\n") },
      { name: "CRLF", source: lines.join("\r\n") },
      {
        name: "mixed CRLF/LF",
        source: lines
          .map((line, idx) => {
            if (idx === lines.length - 1) return line;
            return idx % 2 === 0 ? `${line}\r\n` : `${line}\n`;
          })
          .join(""),
      },
      { name: "standalone CR", source: lines.join("\r") },
    ];

    for (const { name, source } of cases) {
      const defs = extractFunctionDefinitions(source, `src/${name}.ts`);
      expect(defs.map((d) => d.symbolName), `${name} symbols`).toEqual([
        "firstHelper",
        "secondHelper",
        "eofHelper",
      ]);

      expect(defs[0]?.startLine, `${name} firstHelper startLine`).toBe(3);
      expect(defs[0]?.endLine, `${name} firstHelper endLine`).toBe(5);
      expect(defs[0]?.code, `${name} firstHelper code`).toBe(lines.slice(2, 5).join("\n"));

      expect(defs[1]?.startLine, `${name} secondHelper startLine`).toBe(7);
      expect(defs[1]?.endLine, `${name} secondHelper endLine`).toBe(10);
      expect(defs[1]?.code, `${name} secondHelper code`).toBe(lines.slice(6, 10).join("\n"));

      expect(defs[2]?.startLine, `${name} eofHelper startLine`).toBe(12);
      expect(defs[2]?.endLine, `${name} eofHelper endLine`).toBe(14);
      expect(defs[2]?.code, `${name} eofHelper code`).toBe(lines.slice(11, 14).join("\n"));
    }
  });
});
