/**
 * Deterministic Server-Side Template Injection (SSTI) Rules (#3190)
 *
 * Detects template engines rendering user-controlled or request-derived strings as
 * template source instead of passing them as template context variables (CWE-1336):
 *
 * 1. `SEC_SSTI_PYTHON_TEMPLATE_INJECTION` (`CWE-1336`):
 *    - `render_template_string(...)` (Flask)
 *    - `jinja2.Template(...)`, `Template(...)`, `Environment(...).from_string(...)`
 *    - `mako.template.Template(...)`
 *    Flags calls whose first template-source argument is derived from `request.*`
 *    input, f-string interpolation, `.format(...)`, `%`, or string concatenation (`+`),
 *    while allowing static template strings that pass user data purely as variables.
 *
 * 2. `SEC_SSTI_NODE_TEMPLATE_INJECTION` (`CWE-1336`):
 *    - `ejs.render(...)` / `ejs.compile(...)`
 *    - `pug.render(...)` / `pug.compile(...)`
 *    - `handlebars.compile(...)` / `Handlebars.compile(...)`
 *    - eval-style template helpers (`_.template(...)`, `lodash.template(...)`, `doT.template(...)`,
 *      `nunjucks.renderString(...)`, `mustache.render(...)`, `new Function(...)` with request input)
 *    Flags calls receiving request-derived or interpolated template strings while ignoring
 *    static template literals rendered with user data variables.
 *
 * Wired into `src/lib/rules/pattern-rules.ts` (`scanFileWithPatternRules`) and
 * `REGISTERED_RULE_RUNNERS`, with CLI offline docs in `packages/cli/src/explain.ts`.
 */

import { addedLines, parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import { createRuleDisableFilter } from "./disable-resolver";

export const SSTI_RULE_IDS = {
  PYTHON_SSTI: "SEC_SSTI_PYTHON_TEMPLATE_INJECTION",
  NODE_SSTI: "SEC_SSTI_NODE_TEMPLATE_INJECTION",
} as const;

export type SstiRuleId = (typeof SSTI_RULE_IDS)[keyof typeof SSTI_RULE_IDS];

export interface SstiRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
}

const JS_TS_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const PY_FILE_RE = /\.pyw?$/i;

const NODE_REQUEST_SOURCE_RE =
  /\b(?:req|request|ctx\.request)\.(?:query|body|params|headers|cookies)\b|\b(?:await\s+)?(?:req|request)\.json\s*\(\s*\)/;
const PYTHON_REQUEST_SOURCE_RE =
  /\brequest\.(?:args|form|values|json|data|get_json|query_params|path_params)\b/;

function lineNumberAt(text: string, offset: number): number {
  let line = 1;
  const limit = Math.min(offset, text.length);
  for (let i = 0; i < limit; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isCommentLine(line: string): boolean {
  const t = line.trim();
  return !t || t.startsWith("//") || t.startsWith("/*") || t.startsWith("*") || t.startsWith("#");
}

function extractFirstCallArgument(
  text: string,
  openParenSearchStart: number,
): {
  firstArg: string;
  fullArgs: string;
  endIdx: number;
} {
  const openIdx = text.indexOf("(", openParenSearchStart);
  if (openIdx < 0 || openIdx - openParenSearchStart > 120) {
    return { firstArg: "", fullArgs: "", endIdx: openParenSearchStart };
  }

  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let firstCommaIdx = -1;
  const maxEnd = Math.min(text.length, openIdx + 3000);

  for (let i = openIdx; i < maxEnd; i++) {
    const ch = text[i]!;
    const prev = i > 0 ? text[i - 1] : "";
    if (prev !== "\\") {
      if (ch === "'" && !inDouble && !inTemplate) inSingle = !inSingle;
      else if (ch === '"' && !inSingle && !inTemplate) inDouble = !inDouble;
      else if (ch === "`" && !inSingle && !inDouble) inTemplate = !inTemplate;
    }
    if (inSingle || inDouble || inTemplate) continue;

    if (ch === "(" || ch === "[" || ch === "{") {
      depth++;
    } else if (ch === ")" || ch === "]" || ch === "}") {
      depth--;
      if (depth === 0 && ch === ")") {
        const fullArgs = text.slice(openIdx + 1, i);
        const firstArg =
          firstCommaIdx >= 0 ? text.slice(openIdx + 1, firstCommaIdx).trim() : fullArgs.trim();
        return { firstArg, fullArgs, endIdx: i };
      }
    } else if (ch === "," && depth === 1 && firstCommaIdx < 0) {
      firstCommaIdx = i;
    }
  }

  const partial = text.slice(openIdx + 1, maxEnd);
  return { firstArg: partial.trim(), fullArgs: partial, endIdx: maxEnd };
}

function isStaticQuotedLiteral(expr: string): boolean {
  const trimmed = expr.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith('"""') && trimmed.endsWith('"""') && trimmed.length >= 6) {
    return true;
  }
  if (trimmed.startsWith("'''") && trimmed.endsWith("'''") && trimmed.length >= 6) {
    return true;
  }
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    const q = trimmed[0]!;
    const inner = trimmed.slice(1, -1);
    return !inner.includes(q);
  }
  if (trimmed.startsWith("`") && trimmed.endsWith("`")) {
    return !trimmed.includes("${");
  }
  return false;
}

function buildSstiRemediation(stack: "node" | "python"): string {
  if (stack === "python") {
    return [
      "Never interpolate or pass request-controlled strings as template source; pass user input solely as template context variables and use a sandboxed environment (`SandboxedEnvironment`) or precompiled file templates (`render_template`):",
      "```python",
      "from jinja2.sandbox import SandboxedEnvironment",
      "",
      "env = SandboxedEnvironment(autoescape=True)",
      'template = env.from_string("<h1>Hello {{ name }}</h1>")',
      'return template.render(name=request.args.get("name", ""))',
      "```",
    ].join("\n");
  }

  return [
    "Pass a fixed template string (or precompiled template file) with user data supplied only via context variables inside a sandboxed/restricted environment:",
    "```ts",
    'const html = ejs.render("<h1>Hello <%= name %></h1>", { name: String(req.query.name ?? "") });',
    "// Avoid ejs.render(userTemplate), pug.render(userTemplate), handlebars.compile(userTemplate), or eval-style helpers.",
    "```",
  ].join("\n");
}

function makeSstiFinding(params: {
  ruleId: SstiRuleId;
  stack: "node" | "python";
  engineName: string;
  fileLocation: string;
  lineNumber: number;
  codeSnippet: string;
  summary: string;
  sigToken: string;
  repositoryId: string;
  language: string;
}): ScanFinding {
  const remediation = buildSstiRemediation(params.stack);
  const sigInput = `${params.ruleId}:${params.engineName}:${params.sigToken}`;

  return {
    type: "Server-Side Template Injection",
    category: "injection",
    severity: "HIGH",
    confidence: "HIGH",
    confidenceReason: `Deterministic CWE-1336 SSTI rule (${params.engineName})`,
    fileLocation: params.fileLocation,
    lineStart: params.lineNumber,
    lineEnd: params.lineNumber,
    codeSnippet: params.codeSnippet,
    description: `[${params.ruleId}] (CWE-1336) ${params.summary}\n\n${remediation}`,
    remediation,
    guidance: remediation,
    cwe: "CWE-1336",
    matchedSignatures: [params.ruleId, "CWE-1336"],
    complianceTags: ["CWE-1336", "SSTI"],
    language: params.language,
    fingerprint: computeFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Server-Side Template Injection",
      sigInput,
    ),
    dynamicFingerprint: computeDynamicFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Server-Side Template Injection",
      sigInput,
    ).fingerprint,
  };
}

function isDynamicTemplateExpr(
  firstArg: string,
  taintedVars: ReadonlySet<string>,
  requestSourceRegex: RegExp,
  isPython: boolean,
): boolean {
  const expr = firstArg.trim();
  if (!expr) return false;
  if (isStaticQuotedLiteral(expr)) return false;

  if (requestSourceRegex.test(expr)) return true;

  // Dynamic string interpolation / concatenation
  if (expr.startsWith("`") && expr.includes("${")) return true;
  if (isPython && (/^f["']/i.test(expr) || /\.format\s*\(|%\s*(?:\(|[A-Za-z_])/.test(expr))) {
    return true;
  }
  if (expr.includes("+")) return true;

  for (const tv of taintedVars) {
    if (new RegExp(`\\b${escapeRegExp(tv)}\\b`).test(expr)) {
      return true;
    }
  }

  return false;
}

function inspectPythonSsti(
  filename: string,
  source: string,
  addedLineNumbers: Set<number> | null,
  repositoryId: string,
  language: string,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const lines = source.split("\n");

  const hasTemplateContext = /\b(?:render_template_string|from_string|jinja2|mako|Template)\b/.test(
    source,
  );
  if (!hasTemplateContext) return findings;

  // Track request-derived variables & template-source variables built from user input
  const taintedVars = new Set<string>();
  const assignRe = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/gm;
  let am: RegExpExecArray | null;
  while ((am = assignRe.exec(source)) !== null) {
    const varName = am[1]!;
    const rhs = am[2]!.trim();
    if (PYTHON_REQUEST_SOURCE_RE.test(rhs)) {
      taintedVars.add(varName);
      continue;
    }
    if (
      (/^[rf]*f["']/i.test(rhs) || /\.format\s*\(|\+/.test(rhs)) &&
      Array.from(taintedVars).some((tv) => new RegExp(`\\b${escapeRegExp(tv)}\\b`).test(rhs))
    ) {
      taintedVars.add(varName);
    }
  }

  const sinkRe =
    /\b(render_template_string|jinja2\.Template|mako\.template\.Template|Template|[A-Za-z_][A-Za-z0-9_]*\.from_string)\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = sinkRe.exec(source)) !== null) {
    const sinkName = m[1]!;
    const startLine = lineNumberAt(source, m.index);
    if (isCommentLine(lines[startLine - 1] ?? "")) continue;
    if (addedLineNumbers && !addedLineNumbers.has(startLine)) continue;

    // Require `jinja2` or `mako` context for generic bare `Template(`
    if (sinkName === "Template" && !/\b(?:jinja2|mako)\b/.test(source)) {
      continue;
    }

    const { firstArg } = extractFirstCallArgument(source, m.index);
    if (!firstArg) continue;
    if (!isDynamicTemplateExpr(firstArg, taintedVars, PYTHON_REQUEST_SOURCE_RE, true)) continue;

    const engineName =
      /mako/i.test(source) && sinkName.includes("Template") ? "Mako" : "Jinja2/Flask";
    findings.push(
      makeSstiFinding({
        ruleId: SSTI_RULE_IDS.PYTHON_SSTI,
        stack: "python",
        engineName,
        fileLocation: filename,
        lineNumber: startLine,
        codeSnippet: (lines[startLine - 1] ?? m[0]).trim(),
        summary: `${engineName} sink \`${sinkName}(...)\` renders user-controlled or dynamically constructed template source (\`${firstArg}\`) in \`${filename}\`.`,
        sigToken: `${sinkName}:${startLine}`,
        repositoryId,
        language,
      }),
    );
  }

  return findings;
}

function inspectNodeSsti(
  filename: string,
  source: string,
  addedLineNumbers: Set<number> | null,
  repositoryId: string,
  language: string,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const lines = source.split("\n");

  const hasNodeTemplateHint =
    /\b(?:ejs|pug|handlebars|Handlebars|nunjucks|mustache|doT)\b|_\.template\s*\(|lodash\.template\s*\(|\bnew\s+Function\s*\(/i.test(
      source,
    );
  if (!hasNodeTemplateHint) return findings;

  // Track request-derived variables & template-source variables built with user input
  const taintedVars = new Set<string>();
  const assignRe = /\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^\r\n;]+)/g;
  let am: RegExpExecArray | null;
  while ((am = assignRe.exec(source)) !== null) {
    const varName = am[1]!;
    const rhs = am[2]!.trim();
    if (NODE_REQUEST_SOURCE_RE.test(rhs)) {
      taintedVars.add(varName);
      continue;
    }
    if (
      (/`[\s\S]*\$\{/.test(rhs) || rhs.includes("+")) &&
      Array.from(taintedVars).some((tv) => new RegExp(`\\b${escapeRegExp(tv)}\\b`).test(rhs))
    ) {
      taintedVars.add(varName);
    }
  }

  const sinkRe =
    /\b(ejs\.(?:render|compile)|pug\.(?:render|compile)|[Hh]andlebars\.compile|nunjucks\.renderString|mustache\.render|doT\.template|_\.template|lodash\.template|new\s+Function)\s*\(/g;

  let m: RegExpExecArray | null;
  while ((m = sinkRe.exec(source)) !== null) {
    const sinkName = m[1]!.replace(/\s+/g, " ");
    const startLine = lineNumberAt(source, m.index);
    if (isCommentLine(lines[startLine - 1] ?? "")) continue;
    if (addedLineNumbers && !addedLineNumbers.has(startLine)) continue;

    const { firstArg, fullArgs } = extractFirstCallArgument(source, m.index);
    const exprToCheck = sinkName === "new Function" ? fullArgs : firstArg;
    if (!exprToCheck) continue;

    const isEvalHelper =
      sinkName === "new Function" ||
      sinkName === "_.template" ||
      sinkName === "lodash.template" ||
      sinkName === "doT.template";

    const isUnsafe = isDynamicTemplateExpr(exprToCheck, taintedVars, NODE_REQUEST_SOURCE_RE, false);
    if (!isUnsafe) continue;

    const engineName = /^ejs/i.test(sinkName)
      ? "EJS"
      : /^pug/i.test(sinkName)
        ? "Pug"
        : /handlebars/i.test(sinkName)
          ? "Handlebars"
          : isEvalHelper
            ? `Eval-style template (${sinkName})`
            : sinkName;

    findings.push(
      makeSstiFinding({
        ruleId: SSTI_RULE_IDS.NODE_SSTI,
        stack: "node",
        engineName,
        fileLocation: filename,
        lineNumber: startLine,
        codeSnippet: (lines[startLine - 1] ?? m[0]).trim(),
        summary: `${engineName} sink \`${sinkName}(...)\` evaluates request-controlled or interpolated template source (\`${exprToCheck.slice(0, 80)}\`) in \`${filename}\`.`,
        sigToken: `${sinkName}:${startLine}`,
        repositoryId,
        language,
      }),
    );
  }

  return findings;
}

function extractPatchAddedContext(patch: string): {
  text: string;
  addedLineNumbers: Set<number>;
} {
  if (patch.includes("@@")) {
    const parsed = parseUnifiedPatch(patch);
    const added = addedLines(parsed);
    const byLine = new Map<number, string>();
    let maxLine = 0;
    for (const l of parsed.lines) {
      byLine.set(l.number, l.content);
      if (l.number > maxLine) maxLine = l.number;
    }
    const all: string[] = [];
    for (let n = 1; n <= maxLine; n++) {
      all.push(byLine.get(n) ?? "");
    }
    return {
      text: all.join("\n"),
      addedLineNumbers: new Set(added.map((a) => a.number)),
    };
  }

  const rawLines = patch.replace(/\r\n/g, "\n").split("\n");
  const kept: string[] = [];
  const added = new Set<number>();
  let ln = 1;
  for (const line of rawLines) {
    if (line.startsWith("+++") || line.startsWith("---")) continue;
    if (line.startsWith("+")) {
      kept.push(line.slice(1));
      added.add(ln);
      ln++;
    } else if (!line.startsWith("-")) {
      kept.push(line.startsWith(" ") ? line.slice(1) : line);
      ln++;
    }
  }
  return { text: kept.join("\n"), addedLineNumbers: added };
}

/**
 * Pattern-rules pipeline hook called inside `src/lib/rules/pattern-rules.ts` (#3190).
 */
export function scanChangedFileForSsti(
  file: FileChange,
  repositoryId = "default-repo",
  options: { enabled?: boolean; disabledRules?: readonly string[] } = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "patterns",
  );
  if (filter.familyDisabled) return [];

  const isJsTs = JS_TS_FILE_RE.test(file.filename);
  const isPy = PY_FILE_RE.test(file.filename);
  if (!isJsTs && !isPy) return [];

  let source = "";
  let addedLineNumbers: Set<number> | null = null;
  if (file.content && file.content.trim()) {
    source = file.content.replace(/\r\n/g, "\n");
  }
  if (file.patch && file.patch.trim()) {
    const reconstructed = extractPatchAddedContext(file.patch);
    if (!source) source = reconstructed.text;
    if (reconstructed.addedLineNumbers.size > 0) {
      addedLineNumbers = reconstructed.addedLineNumbers;
    }
  }
  if (!source.trim()) return [];

  const language = detectFileLanguage(file.filename).language;

  if (isPy && !filter.isRuleDisabled(SSTI_RULE_IDS.PYTHON_SSTI)) {
    return inspectPythonSsti(file.filename, source, addedLineNumbers, repositoryId, language);
  }
  if (isJsTs && !filter.isRuleDisabled(SSTI_RULE_IDS.NODE_SSTI)) {
    return inspectNodeSsti(file.filename, source, addedLineNumbers, repositoryId, language);
  }

  return [];
}

/**
 * Standalone runner over changed files (also invoked via `pattern-rules.ts`) (#3190).
 */
export function runSstiRules(
  files: readonly FileChange[],
  options: SstiRuleOptions = {},
): ScanFinding[] {
  const repositoryId = options.repositoryId || "default-repo";
  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanChangedFileForSsti(file, repositoryId, options));
  }
  return findings;
}
