import { describe, expect, it } from "vitest";
import { applyScopedUnifiedDiff } from "@/lib/armor/auto-remediation";
import { verifyUnifiedPatchSafety } from "@/lib/patch/patch-safety";
import { applyDeterministicAutofix, AUTOFIX_CODEMOD_IDS } from "./autofix-codemods";

describe("Deterministic security autofix codemods (#3263)", () => {
  it("before/after fixture: hardens insecure Express cookie flags (httpOnly, secure, sameSite)", () => {
    const before = [
      'import type { Response } from "express";',
      "export function setSession(res: Response, sid: string) {",
      '  res.cookie("sid", sid, {',
      "    httpOnly: false,",
      "    secure: false,",
      "  });",
      "}",
      "",
    ].join("\n");

    const expectedAfter = [
      'import type { Response } from "express";',
      "export function setSession(res: Response, sid: string) {",
      '  res.cookie("sid", sid, {',
      "    httpOnly: true,",
      "    secure: true,",
      '    sameSite: "lax"',
      "  });",
      "}",
      "",
    ].join("\n");

    const res = applyDeterministicAutofix(
      {
        ruleId: "SEC_COOKIE_MISSING_HTTPONLY",
        type: "Insecure Cookie Configuration",
        cwe: "CWE-1004",
        fileLocation: "src/auth/session.ts",
        lineStart: 3,
        lineEnd: 6,
        codeSnippet: "httpOnly: false, secure: false",
      },
      before,
    );

    expect(res.applicable).toBe(true);
    expect(res.codemodId).toBe(AUTOFIX_CODEMOD_IDS.COOKIE_FLAGS);
    expect(res.fixedContent).toBe(expectedAfter);
    expect(
      verifyUnifiedPatchSafety(res.patchDiff!, { expectedPath: "src/auth/session.ts" }).safe,
    ).toBe(true);
    expect(applyScopedUnifiedDiff(res.patchDiff!, "src/auth/session.ts", before)).toBe(
      expectedAfter,
    );
  });

  it("before/after fixture: hardens 2-arg cookie calls and Python set_cookie flags", () => {
    const jsBefore = [
      "export function issueToken(res: any, tok: string) {",
      '  res.cookie("auth", tok);',
      "}",
      "",
    ].join("\n");

    const jsRes = applyDeterministicAutofix(
      {
        ruleId: "SEC_COOKIE_MISSING_SECURE",
        type: "Insecure Cookie Configuration",
        fileLocation: "src/auth/token.ts",
        lineStart: 2,
      },
      jsBefore,
    );
    expect(jsRes.applicable).toBe(true);
    expect(jsRes.fixedContent).toContain('{ httpOnly: true, secure: true, sameSite: "lax" }');

    const pyBefore = [
      "def set_auth(resp, val):",
      '    resp.set_cookie("session", val, httponly=False)',
      "",
    ].join("\n");

    const pyRes = applyDeterministicAutofix(
      {
        ruleId: "SEC_COOKIE_MISSING_HTTPONLY",
        type: "Insecure Cookie Configuration",
        fileLocation: "src/auth/cookies.py",
        lineStart: 2,
      },
      pyBefore,
    );
    expect(pyRes.applicable).toBe(true);
    expect(pyRes.fixedContent).toContain('httponly=True, secure=True, samesite="Lax"');
  });

  it("before/after fixture: re-enables Node.js TLS rejectUnauthorized and NODE_TLS_REJECT_UNAUTHORIZED", () => {
    const before = [
      'import https from "node:https";',
      'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";',
      "export const agent = new https.Agent({ rejectUnauthorized: false });",
      "",
    ].join("\n");

    const expectedAfter = [
      'import https from "node:https";',
      'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1";',
      "export const agent = new https.Agent({ rejectUnauthorized: true });",
      "",
    ].join("\n");

    const res = applyDeterministicAutofix(
      {
        ruleId: "SEC_JS_TLS_REJECT_UNAUTHORIZED",
        type: "Insecure Transport",
        fileLocation: "src/http/client.ts",
        lineStart: 2,
        lineEnd: 3,
      },
      before,
    );

    expect(res.applicable).toBe(true);
    expect(res.codemodId).toBe(AUTOFIX_CODEMOD_IDS.TLS_VERIFICATION);
    expect(res.fixedContent).toBe(expectedAfter);
    expect(
      verifyUnifiedPatchSafety(res.patchDiff!, { expectedPath: "src/http/client.ts" }).safe,
    ).toBe(true);
  });

  it("before/after fixture: replaces safe eval() JSON parsing and refuses unsafe dynamic code eval()", () => {
    const before = [
      "export function parsePayload(rawJson: string) {",
      "  return eval('(' + rawJson + ')');",
      "}",
      "",
    ].join("\n");

    const expectedAfter = [
      "export function parsePayload(rawJson: string) {",
      "  return JSON.parse(rawJson);",
      "}",
      "",
    ].join("\n");

    const res = applyDeterministicAutofix(
      {
        ruleId: "SEC_JS_EVAL_USAGE",
        type: "Code Injection",
        fileLocation: "src/utils/parse.ts",
        lineStart: 2,
        codeSnippet: "return eval('(' + rawJson + ')');",
      },
      before,
    );

    expect(res.applicable).toBe(true);
    expect(res.codemodId).toBe(AUTOFIX_CODEMOD_IDS.EVAL_JSON_PARSE);
    expect(res.fixedContent).toBe(expectedAfter);

    const directBefore = [
      "export function decode(data: string) {",
      "  return eval(data);",
      "}",
      "",
    ].join("\n");
    const directRes = applyDeterministicAutofix(
      {
        ruleId: "SEC_JS_EVAL_USAGE",
        type: "Code Injection",
        fileLocation: "src/utils/decode.ts",
        lineStart: 2,
        codeSnippet: "return eval(data);",
      },
      directBefore,
    );
    expect(directRes.applicable).toBe(true);
    expect(directRes.fixedContent).toContain("return JSON.parse(data);");

    const complexUnsafe = [
      "export function runDynamic(a: string, b: string) {",
      '  return eval(a + ";" + b);',
      "}",
      "",
    ].join("\n");
    const refused = applyDeterministicAutofix(
      {
        ruleId: "SEC_JS_EVAL_USAGE",
        type: "Code Injection",
        fileLocation: "src/utils/dynamic.ts",
        lineStart: 2,
        codeSnippet: 'return eval(a + ";" + b);',
      },
      complexUnsafe,
    );
    expect(refused.applicable).toBe(false);
    expect(refused.reason).toContain("manual refactoring");
  });
});
