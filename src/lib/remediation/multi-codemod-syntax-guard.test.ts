import { describe, expect, it } from "vitest";
import {
  deduplicateModuleImports,
  planNonOverlappingCodemodEdits,
  verifyPatchedSyntaxIntegrity,
} from "./multi-codemod-syntax-guard";
import { applyMultiFindingCodemodBatch } from "./autofix-codemods";
import { verifyAutofixResolution } from "./autofix-pr-orchestrator";

describe("multi-codemod-syntax-guard (#3381)", () => {
  it("applies non-overlapping edits bottom-up without offset drift and skips overlaps cleanly", () => {
    const source = [
      'import crypto from "node:crypto";',
      "export function demo(raw: string) {",
      "  const a = eval(raw);",
      "  const b = { rejectUnauthorized: false };",
      "  return [a, b];",
      "}",
      "",
    ].join("\n");

    const evalIdx = source.indexOf("eval(raw)");
    const tlsIdx = source.indexOf("rejectUnauthorized: false");
    const nestedIdx = evalIdx + 2; // Overlaps with evalIdx..evalIdx+9

    const plan = planNonOverlappingCodemodEdits(source, [
      {
        findingId: "f-nested-low",
        startOffset: nestedIdx,
        endOffset: nestedIdx + 4,
        replacement: "NOOP",
        priority: 1,
      },
      {
        findingId: "f-tls",
        startOffset: tlsIdx,
        endOffset: tlsIdx + "rejectUnauthorized: false".length,
        replacement: "rejectUnauthorized: true",
        priority: 5,
      },
      {
        findingId: "f-eval",
        startOffset: evalIdx,
        endOffset: evalIdx + "eval(raw)".length,
        replacement: "JSON.parse(raw)",
        priority: 10,
      },
    ]);

    expect(plan.appliedFindingIds).toEqual(["f-eval", "f-tls"]);
    expect(plan.skippedEdits).toHaveLength(1);
    expect(plan.skippedEdits[0]?.findingId).toBe("f-nested-low");
    expect(plan.skippedEdits[0]?.reason).toBe("OVERLAPPING_CODEMOD_SKIPPED");
    expect(plan.patchedContent).toContain("JSON.parse(raw)");
    expect(plan.patchedContent).toContain("rejectUnauthorized: true");
  });

  it("ignores delimiters inside strings, template literals, and comments while catching broken braces", () => {
    const validBefore = [
      "export function safe(v: string) {",
      '  const msg = "unclosed } inside string";',
      "  // comment } brace",
      "  const tpl = `hello ${v} }` ;",
      "  return msg + tpl;",
      "}",
    ].join("\n");

    const validAfter = validBefore.replace("hello", "world");
    const ok = verifyPatchedSyntaxIntegrity(validBefore, validAfter, "src/safe.ts");
    expect(ok.valid).toBe(true);
    expect(ok.balanced).toBe(true);

    const brokenAfter = validBefore.replace("return msg + tpl;\n}", "return msg + tpl;");
    const bad = verifyPatchedSyntaxIntegrity(validBefore, brokenAfter, "src/safe.ts");
    expect(bad.valid).toBe(false);
    expect(bad.unclosedCount).toBe(1);
  });

  it("deduplicates repeated imports and wires into autofix-codemods and autofix-pr-orchestrator", () => {
    const dedup = deduplicateModuleImports(
      [
        'import crypto from "node:crypto";',
        'import https from "node:https";',
        'import crypto from "node:crypto";',
        "export const x = 1;",
        "",
      ].join("\n"),
    );
    expect(dedup.removedDuplicateImports).toEqual(['import crypto from "node:crypto";']);
    expect(dedup.content.match(/node:crypto/g)).toHaveLength(1);

    const multiBefore = [
      "import ast",
      "export function run(raw: string) {",
      '  res.cookie("sid", raw);',
      "  return eval(raw);",
      "}",
      "",
    ].join("\n");
    const batch = applyMultiFindingCodemodBatch(
      [
        {
          id: "f1",
          ruleId: "SEC_COOKIE_MISSING_SECURE",
          type: "Insecure Cookie Configuration",
          fileLocation: "src/app.ts",
          lineStart: 3,
        },
        {
          id: "f2",
          ruleId: "SEC_JS_EVAL_USAGE",
          type: "Code Injection",
          fileLocation: "src/app.ts",
          lineStart: 4,
        },
      ],
      multiBefore,
    );
    expect(batch.applied).toBe(true);
    expect(batch.fixedContent).toContain("sameSite");
    expect(batch.fixedContent).toContain("JSON.parse(raw)");

    // Orchestrator verification rejects syntactically corrupted output even if scan rules pass
    const orchestratorSyntaxGate = verifyAutofixResolution({
      filePath: "src/app.ts",
      originalSource: "export function ok(raw: string) { return eval(raw); }\n",
      patchedSource: "export function ok(raw: string) { return JSON.parse(raw);\n",
      codemodId: "AUTOFIX_EVAL_JSON_PARSE",
      scanRunner: () => [],
    });
    expect(orchestratorSyntaxGate.passed).toBe(false);
    expect(orchestratorSyntaxGate.reason).toContain("delimiter corruption");
  });
});
