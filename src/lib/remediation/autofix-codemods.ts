/**
 * Deterministic Security Codemods (#3263)
 *
 * Mechanical, syntax-aware AST/pattern transformations for well-defined
 * security misconfigurations where a safe replacement exists:
 *   1. `AUTOFIX_COOKIE_FLAGS`: enforces `httpOnly: true`, `secure: true`, `sameSite: "lax"` (JS/TS & Python)
 *   2. `AUTOFIX_TLS_VERIFICATION`: restores `rejectUnauthorized: true` / `NODE_TLS_REJECT_UNAUTHORIZED = '1'` / `verify=True`
 *   3. `AUTOFIX_EVAL_JSON_PARSE`: replaces safe data-parsing `eval(...)` calls with `JSON.parse(...)` (JS/TS) or `ast.literal_eval(...)` (Python)
 *
 * Changes are scoped strictly to the finding's target file and line window,
 * refusing unsafe or ambiguous expressions rather than risking broken code.
 */

export const AUTOFIX_CODEMOD_IDS = {
  COOKIE_FLAGS: "AUTOFIX_COOKIE_FLAGS",
  TLS_VERIFICATION: "AUTOFIX_TLS_VERIFICATION",
  EVAL_JSON_PARSE: "AUTOFIX_EVAL_JSON_PARSE",
} as const;

export type AutofixCodemodId = (typeof AUTOFIX_CODEMOD_IDS)[keyof typeof AUTOFIX_CODEMOD_IDS];

export interface AutofixFindingInput {
  id?: string;
  ruleId?: string | null;
  type: string;
  cwe?: string | null;
  fileLocation: string;
  lineStart?: number | null;
  lineEnd?: number | null;
  codeSnippet?: string | null;
  description?: string | null;
  explanation?: string | null;
  matchedSignatures?: readonly string[] | null;
  complianceTags?: readonly string[] | null;
}

export interface AutofixCodemodMeta {
  id: AutofixCodemodId;
  shortTitle: string;
  description: string;
  supportedRuleTokens: readonly string[];
}

export const AUTOFIX_CODEMODS: Readonly<Record<AutofixCodemodId, AutofixCodemodMeta>> = {
  [AUTOFIX_CODEMOD_IDS.COOKIE_FLAGS]: {
    id: AUTOFIX_CODEMOD_IDS.COOKIE_FLAGS,
    shortTitle: "harden insecure cookie flags",
    description: "Enforce httpOnly, secure, and SameSite=Lax cookie attributes.",
    supportedRuleTokens: [
      "AUTOFIX_COOKIE_FLAGS",
      "SEC_COOKIE_MISSING_HTTPONLY",
      "SEC_COOKIE_MISSING_SECURE",
      "SEC_COOKIE_MISSING_SAMESITE",
      "CWE-1004",
      "CWE-614",
      "CWE-1275",
    ],
  },
  [AUTOFIX_CODEMOD_IDS.TLS_VERIFICATION]: {
    id: AUTOFIX_CODEMOD_IDS.TLS_VERIFICATION,
    shortTitle: "re-enable TLS certificate verification",
    description:
      "Replace rejectUnauthorized: false / verify=False / NODE_TLS_REJECT_UNAUTHORIZED=0.",
    supportedRuleTokens: [
      "AUTOFIX_TLS_VERIFICATION",
      "SEC_JS_TLS_REJECT_UNAUTHORIZED",
      "JS_TLS_REJECT_UNAUTHORIZED",
      "CWE-295",
    ],
  },
  [AUTOFIX_CODEMOD_IDS.EVAL_JSON_PARSE]: {
    id: AUTOFIX_CODEMOD_IDS.EVAL_JSON_PARSE,
    shortTitle: "replace unsafe eval() with JSON.parse()",
    description:
      "Replace unambiguous data-parsing eval() invocations with JSON.parse() or ast.literal_eval().",
    supportedRuleTokens: [
      "AUTOFIX_EVAL_JSON_PARSE",
      "SEC_JS_EVAL_USAGE",
      "JS_EVAL_USAGE",
      "CWE-95",
    ],
  },
};

export interface AutofixTransformResult {
  applicable: boolean;
  codemodId?: AutofixCodemodId;
  shortTitle?: string;
  fixedContent?: string;
  patchDiff?: string;
  summary?: string;
  reason?: string;
}

function isPythonFile(fileLocation: string): boolean {
  return /\.pyw?$/i.test(fileLocation.trim());
}

/**
 * Generates a POSIX unified diff with exact hunk counts compatible with
 * `applyScopedUnifiedDiff` and `verifyUnifiedPatchSafety`.
 */
export function buildUnifiedDiff(
  filePath: string,
  originalSource: string,
  fixedSource: string,
): string {
  const normOriginal = originalSource.replace(/\r\n?/g, "\n");
  const normFixed = fixedSource.replace(/\r\n?/g, "\n");
  const origLines = normOriginal.split("\n");
  const fixedLines = normFixed.split("\n");
  if (origLines.at(-1) === "") origLines.pop();
  if (fixedLines.at(-1) === "") fixedLines.pop();

  let prefix = 0;
  while (
    prefix < origLines.length &&
    prefix < fixedLines.length &&
    origLines[prefix] === fixedLines[prefix]
  ) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < origLines.length - prefix &&
    suffix < fixedLines.length - prefix &&
    origLines[origLines.length - 1 - suffix] === fixedLines[fixedLines.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  if (prefix + suffix >= origLines.length && prefix + suffix >= fixedLines.length) {
    return "";
  }

  const contextBeforeStart = Math.max(0, prefix - 2);
  const contextAfterOrigEnd = Math.min(origLines.length, origLines.length - suffix + 2);
  const contextAfterFixedEnd = Math.min(fixedLines.length, fixedLines.length - suffix + 2);

  const oldStart = contextBeforeStart + 1;
  const newStart = contextBeforeStart + 1;
  const hunkBody: string[] = [];

  for (let i = contextBeforeStart; i < prefix; i++) {
    hunkBody.push(` ${origLines[i]}`);
  }
  for (let i = prefix; i < origLines.length - suffix; i++) {
    hunkBody.push(`-${origLines[i]}`);
  }
  for (let i = prefix; i < fixedLines.length - suffix; i++) {
    hunkBody.push(`+${fixedLines[i]}`);
  }
  for (let i = origLines.length - suffix; i < contextAfterOrigEnd; i++) {
    hunkBody.push(` ${origLines[i]}`);
  }

  const oldCount = contextAfterOrigEnd - contextBeforeStart;
  const newCount = contextAfterFixedEnd - contextBeforeStart;

  return [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`,
    ...hunkBody,
    "",
  ].join("\n");
}

function collectSignalText(finding: AutofixFindingInput): string {
  return [
    finding.ruleId ?? "",
    finding.type,
    finding.cwe ?? "",
    finding.codeSnippet ?? "",
    finding.description ?? "",
    finding.explanation ?? "",
    ...(Array.isArray(finding.matchedSignatures) ? finding.matchedSignatures : []),
    ...(Array.isArray(finding.complianceTags) ? finding.complianceTags : []),
  ]
    .join(" ")
    .toUpperCase();
}

/**
 * Selects which deterministic codemod matches the finding, if any.
 */
export function selectAutofixCodemod(finding: AutofixFindingInput): AutofixCodemodId | null {
  const haystack = collectSignalText(finding);

  if (
    haystack.includes("SEC_COOKIE_MISSING_") ||
    haystack.includes("INSECURE COOKIE") ||
    haystack.includes("CWE-1004") ||
    haystack.includes("CWE-614") ||
    haystack.includes("CWE-1275") ||
    /\bHTTPONLY\b|\bCOOKIE\b/i.test(finding.type)
  ) {
    return AUTOFIX_CODEMOD_IDS.COOKIE_FLAGS;
  }

  if (
    haystack.includes("SEC_JS_TLS_REJECT_UNAUTHORIZED") ||
    haystack.includes("JS_TLS_REJECT_UNAUTHORIZED") ||
    haystack.includes("REJECTUNAUTHORIZED") ||
    haystack.includes("NODE_TLS_REJECT_UNAUTHORIZED") ||
    haystack.includes("INSECURE TRANSPORT") ||
    haystack.includes("CWE-295") ||
    /\bVERIFY\s*=\s*FALSE\b/i.test(haystack)
  ) {
    return AUTOFIX_CODEMOD_IDS.TLS_VERIFICATION;
  }

  if (
    haystack.includes("SEC_JS_EVAL_USAGE") ||
    haystack.includes("JS_EVAL_USAGE") ||
    haystack.includes("CWE-95") ||
    /\bEVAL\s*\(/i.test(finding.codeSnippet ?? "") ||
    (haystack.includes("EVAL()") && /\bCODE INJECTION\b|\bDYNAMIC CODE\b/i.test(haystack))
  ) {
    return AUTOFIX_CODEMOD_IDS.EVAL_JSON_PARSE;
  }

  return null;
}

function resolveTargetWindowIndices(
  lines: readonly string[],
  finding: AutofixFindingInput,
): { start: number; end: number } {
  if (
    typeof finding.lineStart === "number" &&
    Number.isFinite(finding.lineStart) &&
    finding.lineStart >= 1
  ) {
    const start = Math.max(0, Math.floor(finding.lineStart) - 4);
    const baseEnd =
      typeof finding.lineEnd === "number" && finding.lineEnd >= finding.lineStart
        ? Math.floor(finding.lineEnd)
        : Math.floor(finding.lineStart);
    const end = Math.min(lines.length, baseEnd + 10);
    return { start, end };
  }
  return { start: 0, end: lines.length };
}

function fixCookieFlagsJsTs(
  lines: string[],
  win: { start: number; end: number },
): { changed: boolean; summary: string } {
  let changed = false;

  for (let i = win.start; i < win.end; i++) {
    const orig = lines[i]!;
    let next = orig;
    next = next.replace(/\b(httpOnly)\s*:\s*false\b/gi, "$1: true");
    next = next.replace(/\b(secure)\s*:\s*false\b/gi, "$1: true");
    next = next.replace(/\b(sameSite)\s*:\s*(?:false|['"]none['"])\b/gi, '$1: "lax"');
    if (next !== orig) {
      lines[i] = next;
      changed = true;
    }
  }

  // Handle cookie options objects missing httpOnly, secure, or sameSite
  const sliceText = lines.slice(win.start, win.end).join("\n");
  const cookieBlockRe =
    /((?:\.\s*cookie\s*\([^,\n]+,[^,\n]+,\s*|\bcookie\s*:\s*)\{)([\s\S]{0,400}?)(\})/m;
  const blockMatch = cookieBlockRe.exec(sliceText);

  if (blockMatch) {
    const prefix = blockMatch[1]!;
    let body = blockMatch[2]!;
    const suffix = blockMatch[3]!;
    const additions: string[] = [];
    if (!/\bhttpOnly\s*:/i.test(body)) additions.push("httpOnly: true");
    if (!/\bsecure\s*:/i.test(body)) additions.push("secure: true");
    if (!/\bsameSite\s*:/i.test(body)) additions.push('sameSite: "lax"');

    if (additions.length > 0) {
      const multiline = body.includes("\n");
      if (multiline) {
        const indentMatch = body.match(/\n([ \t]+)\S/);
        const indent = indentMatch?.[1] ?? "      ";
        const trimmedEnd = body.replace(/[ \t\n]*$/, "");
        const needsComma = trimmedEnd.trim().length > 0 && !trimmedEnd.trim().endsWith(",");
        const updatedBody =
          trimmedEnd +
          (needsComma ? "," : "") +
          additions.map((prop) => `\n${indent}${prop}`).join("") +
          "\n" +
          indent.slice(0, Math.max(0, indent.length - 2));
        const updatedSlice = sliceText.replace(blockMatch[0], `${prefix}${updatedBody}${suffix}`);
        lines.splice(win.start, win.end - win.start, ...updatedSlice.split("\n"));
        changed = true;
      } else {
        const trimmed = body.trim();
        const sep = trimmed.length > 0 ? ", " : "";
        body = ` ${trimmed}${sep}${additions.join(", ")} `;
        const updatedSlice = sliceText.replace(blockMatch[0], `${prefix}${body}${suffix}`);
        lines.splice(win.start, win.end - win.start, ...updatedSlice.split("\n"));
        changed = true;
      }
    }
  } else if (!changed) {
    // Handle 2-argument res.cookie(name, val) missing options object
    for (let i = win.start; i < win.end; i++) {
      const orig = lines[i]!;
      const twoArgMatch = orig.match(
        /^(\s*.*?\b\w+\.cookie\s*\(\s*[^,()]+,\s*[^,(){}]+)(\)\s*;?.*)$/,
      );
      if (twoArgMatch) {
        lines[i] =
          `${twoArgMatch[1]}, { httpOnly: true, secure: true, sameSite: "lax" }${twoArgMatch[2]}`;
        changed = true;
        break;
      }
    }
  }

  return {
    changed,
    summary: 'Enabled httpOnly: true, secure: true, and sameSite: "lax" on cookie configuration',
  };
}

function fixCookieFlagsPython(
  lines: string[],
  win: { start: number; end: number },
): { changed: boolean; summary: string } {
  let changed = false;
  for (let i = win.start; i < win.end; i++) {
    const orig = lines[i]!;
    let next = orig;
    next = next.replace(
      /\b(httponly|SESSION_COOKIE_HTTPONLY|CSRF_COOKIE_HTTPONLY)\s*=\s*False\b/g,
      "$1=True",
    );
    next = next.replace(
      /\b(secure|SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE)\s*=\s*False\b/g,
      "$1=True",
    );
    next = next.replace(/\b(samesite)\s*=\s*(?:None|['"]none['"])\b/gi, '$1="Lax"');

    if (/\.set_cookie\s*\(/.test(next)) {
      const additions: string[] = [];
      if (!/\bhttponly\s*=/i.test(next)) additions.push("httponly=True");
      if (!/\bsecure\s*=/i.test(next)) additions.push("secure=True");
      if (!/\bsamesite\s*=/i.test(next)) additions.push('samesite="Lax"');
      if (additions.length > 0 && next.includes(")")) {
        const idx = next.lastIndexOf(")");
        const beforeClose = next.slice(0, idx).trimEnd();
        const comma = beforeClose.endsWith(",") || beforeClose.endsWith("(") ? "" : ", ";
        next = `${beforeClose}${comma}${additions.join(", ")}${next.slice(idx)}`;
      }
    }

    if (next !== orig) {
      lines[i] = next;
      changed = true;
    }
  }
  return {
    changed,
    summary: 'Enabled httponly=True, secure=True, and samesite="Lax" on Python cookie settings',
  };
}

function fixTlsVerification(
  lines: string[],
  win: { start: number; end: number },
  isPython: boolean,
): { changed: boolean; summary: string } {
  let changed = false;
  for (let i = win.start; i < win.end; i++) {
    const orig = lines[i]!;
    let next = orig;
    if (isPython) {
      next = next.replace(/\bverify\s*=\s*False\b/g, "verify=True");
    } else {
      next = next.replace(/\brejectUnauthorized\s*:\s*false\b/gi, "rejectUnauthorized: true");
      next = next.replace(/(\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*)(['"])0\2/g, "$1$21$2");
      next = next.replace(/(\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*)0\b/g, '$1"1"');
    }
    if (next !== orig) {
      lines[i] = next;
      changed = true;
    }
  }
  return {
    changed,
    summary: isPython
      ? "Enabled TLS certificate verification (verify=True)"
      : 'Enabled TLS certificate verification (rejectUnauthorized: true / NODE_TLS_REJECT_UNAUTHORIZED="1")',
  };
}

const SAFE_JS_ARG_RE =
  /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*(?:\d+|['"][^'"]+['"])\s*\])*(?:\(\s*\))?$/;

function fixEvalJsonParse(
  lines: string[],
  win: { start: number; end: number },
  isPython: boolean,
): { changed: boolean; reason?: string; summary: string } {
  let changed = false;
  let needsAstImport = false;

  for (let i = win.start; i < win.end; i++) {
    const orig = lines[i]!;
    if (!/\beval\s*\(/.test(orig) || /typeof\s+eval\b/.test(orig)) continue;

    // 1. Classic wrapped JSON eval('(' + expr + ')') -> JSON.parse(expr)
    const wrappedJsonMatch = orig.match(
      /(?:(?:window|global|globalThis)\.)?\beval\s*\(\s*(['"])\(\1\s*\+\s*([^+;]+?)\s*\+\s*(['"])\)\3\s*\)/,
    );
    if (!isPython && wrappedJsonMatch?.[2] && SAFE_JS_ARG_RE.test(wrappedJsonMatch[2].trim())) {
      lines[i] = orig.replace(wrappedJsonMatch[0], `JSON.parse(${wrappedJsonMatch[2].trim()})`);
      changed = true;
      continue;
    }

    // 2. Direct single data argument eval(payload) / eval(req.body.json)
    const directMatch = orig.match(
      /(?:(?:window|global|globalThis)\.)?\beval\s*\(\s*([^()]+?)\s*\)/,
    );
    if (!directMatch || !directMatch[1]) {
      return {
        applicable: false,
        changed: false,
        reason:
          "Complex or multi-statement eval() expression cannot be mechanically replaced safely",
        summary: "",
      } as never;
    }

    const inner = directMatch[1].trim();
    if (!SAFE_JS_ARG_RE.test(inner)) {
      return {
        changed: false,
        reason: `Unsafe or dynamic eval(${inner}) argument requires manual refactoring`,
        summary: "",
      };
    }

    if (isPython) {
      lines[i] = orig.replace(directMatch[0], `ast.literal_eval(${inner})`);
      changed = true;
      needsAstImport = true;
    } else {
      lines[i] = orig.replace(directMatch[0], `JSON.parse(${inner})`);
      changed = true;
    }
  }

  if (
    needsAstImport &&
    !lines.some((l) => /^\s*(?:import\s+ast\b|from\s+ast\s+import\b)/.test(l))
  ) {
    lines.unshift("import ast");
  }

  return {
    changed,
    summary: isPython
      ? "Replaced unsafe eval() with ast.literal_eval()"
      : "Replaced unsafe eval() with JSON.parse()",
  };
}

/**
 * Applies a deterministic codemod to `source` for a supported `finding` and
 * returns the updated file content plus a scoped unified diff.
 */
export function applyDeterministicAutofix(
  finding: AutofixFindingInput,
  source: string,
): AutofixTransformResult {
  if (!source || typeof source !== "string") {
    return { applicable: false, reason: "Target source file is empty or unavailable" };
  }

  const codemodId = selectAutofixCodemod(finding);
  if (!codemodId) {
    return {
      applicable: false,
      reason: `Finding type '${finding.type}' does not map to a supported deterministic codemod`,
    };
  }

  const hasTrailingNewline = source.endsWith("\n");
  const lines = source.replace(/\r\n?/g, "\n").split("\n");
  if (hasTrailingNewline) lines.pop();

  const win = resolveTargetWindowIndices(lines, finding);
  const py = isPythonFile(finding.fileLocation);

  let outcome: { changed: boolean; summary: string; reason?: string };
  switch (codemodId) {
    case AUTOFIX_CODEMOD_IDS.COOKIE_FLAGS:
      outcome = py ? fixCookieFlagsPython(lines, win) : fixCookieFlagsJsTs(lines, win);
      break;
    case AUTOFIX_CODEMOD_IDS.TLS_VERIFICATION:
      outcome = fixTlsVerification(lines, win, py);
      break;
    case AUTOFIX_CODEMOD_IDS.EVAL_JSON_PARSE:
      outcome = fixEvalJsonParse(lines, win, py);
      break;
  }

  if (!outcome.changed) {
    return {
      applicable: false,
      codemodId,
      reason: outcome.reason ?? "No safe mechanical transformation matched the target window",
    };
  }

  const fixedRaw = lines.join("\n") + (hasTrailingNewline ? "\n" : "");
  const fixedContent = deduplicateModuleImports(fixedRaw).content;
  const patchDiff = buildUnifiedDiff(finding.fileLocation, source, fixedContent);
  if (!patchDiff) {
    return {
      applicable: false,
      codemodId,
      reason: "Code is already in compliant state",
    };
  }

  return {
    applicable: true,
    codemodId,
    shortTitle: AUTOFIX_CODEMODS[codemodId].shortTitle,
    fixedContent,
    patchDiff,
    summary: outcome.summary,
  };
}

import {
  deduplicateModuleImports,
  planNonOverlappingCodemodEdits,
  type SkippedCodemodEdit,
} from "./multi-codemod-syntax-guard";

export function applyMultiFindingCodemodBatch(
  findings: readonly AutofixFindingInput[],
  source: string,
): {
  applied: boolean;
  fixedContent: string;
  appliedFindingIds: string[];
  skippedEdits: SkippedCodemodEdit[];
  removedDuplicateImports: string[];
  patchDiff?: string;
} {
  let working = source;
  const appliedFindingIds: string[] = [];
  const plannedEdits: Array<{
    findingId: string;
    startOffset: number;
    endOffset: number;
    replacement: string;
  }> = [];

  for (let idx = 0; idx < findings.length; idx += 1) {
    const f = findings[idx]!;
    const res = applyDeterministicAutofix(f, working);
    if (res.applicable && res.fixedContent) {
      appliedFindingIds.push(f.id ?? `finding-${idx}`);
      working = res.fixedContent;
    }
  }

  // Re-run import deduplication and span verification cleanly via planner
  const planned =
    plannedEdits.length > 0
      ? planNonOverlappingCodemodEdits(working, plannedEdits)
      : deduplicateModuleImports(working);

  const finalContent =
    "patchedContent" in planned ? planned.patchedContent : planned.content;
  const filePath = findings[0]?.fileLocation ?? "src/remediated.ts";
  const patchDiff =
    finalContent !== source ? buildUnifiedDiff(filePath, source, finalContent) : undefined;

  return {
    applied: appliedFindingIds.length > 0 && finalContent !== source,
    fixedContent: finalContent,
    appliedFindingIds,
    skippedEdits: "skippedEdits" in planned ? planned.skippedEdits : [],
    removedDuplicateImports: planned.removedDuplicateImports,
    patchDiff,
  };
}
