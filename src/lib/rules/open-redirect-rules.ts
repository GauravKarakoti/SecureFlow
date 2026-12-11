/**
 * Deterministic Open Redirect Security Rules (#2161)
 *
 * Detects CWE-601 Open Redirect sinks across Express, Flask/Django, and FastAPI:
 * - Express / Node: res.redirect(), response.redirect(), Response.redirect(), redirect()
 * - Flask / Django: redirect(), flask.redirect(), HttpResponseRedirect(), HttpResponsePermanentRedirect()
 * - FastAPI: RedirectResponse(), Response.redirect()
 *
 * Flags calls whose target comes directly or indirectly from user input
 * (query parameters, form fields, headers) without a visible validation step
 * (allowlist check, relative path enforcement, or safe URL verification).
 */

import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import type { Severity } from "@/lib/severity";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export const OPEN_REDIRECT_RULE_IDS = {
  OPEN_REDIRECT: "SEC_OPEN_REDIRECT",
} as const;

export type OpenRedirectRuleId =
  (typeof OPEN_REDIRECT_RULE_IDS)[keyof typeof OPEN_REDIRECT_RULE_IDS];

export interface OpenRedirectRuleFinding {
  ruleId: OpenRedirectRuleId;
  cwe: "CWE-601";
  severity: Severity;
  type: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  oneLineFix: string;
  remediation: string;
}

export interface OpenRedirectRuleOptions {
  enabled?: boolean;
  disabledRules?: string[];
  repositoryId?: string;
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind?: "added" | "context";
}

/** Sinks for Express / Node / JavaScript / TypeScript */
const JS_REDIRECT_SINKS = [
  /\b(?:res|response|Response)\s*\.\s*redirect\s*\(/,
  /(?:^|[^\w$])redirect\s*\(/,
];

/** Sinks for Python (Flask, Django, FastAPI) */
const PY_REDIRECT_SINKS = [
  /(?:^|[^\w])(?:flask\.)?redirect\s*\(/,
  /(?:^|[^\w])HttpResponseRedirect\s*\(/,
  /(?:^|[^\w])HttpResponsePermanentRedirect\s*\(/,
  /(?:^|[^\w])RedirectResponse\s*\(/,
];

/** Direct request input patterns */
const JS_DIRECT_INPUT_PATTERNS = [
  /\breq(?:uest)?\s*\.\s*query\b/,
  /\breq(?:uest)?\s*\.\s*body\b/,
  /\breq(?:uest)?\s*\.\s*params\b/,
  /\breq(?:uest)?\s*\.\s*param\s*\(/,
  /\bsearchParams\s*\.\s*get\s*\(/,
  /\breq\s*\.\s*nextUrl\b/,
  /\bnew\s+URL\s*\(.*?\)\s*\.\s*searchParams\b/,
];

const PY_DIRECT_INPUT_PATTERNS = [
  /\brequest\s*\.\s*args\b/,
  /\brequest\s*\.\s*form\b/,
  /\brequest\s*\.\s*values\b/,
  /\brequest\s*\.\s*GET\b/,
  /\brequest\s*\.\s*POST\b/,
  /\b(?:request\.)?query_params\b/,
];

/** Parameter names commonly carrying redirect target URLs */
const REDIRECT_PARAM_NAMES = new Set([
  "next",
  "redirect",
  "redirect_url",
  "redirecturl",
  "returnurl",
  "return_url",
  "target",
  "target_url",
  "dest",
  "destination",
  "continue",
  "continue_url",
  "url",
  "to",
  "goto",
]);

/** Visible validation / safety indicators */
const VALIDATION_PATTERNS = [
  // Allowlist keywords & collection checks
  /\b(?:ALLOWED|ALLOWED_HOSTS|ALLOWED_DOMAINS|ALLOWED_URLS|SAFE_URLS|ALLOWLIST|WHITELIST|allowlist|whitelist|trusted_domains|TRUSTED_HOSTS|SAFE_DOMAINS)\b/,
  /\.(?:includes|has)\s*\(/,
  /\bin\s+(?:ALLOWED|allowlist|whitelist|trusted|allowed_hosts|allowed_urls|SAFE_URLS)/i,
  // Relative path validation
  /\.startsWith\s*\(\s*["']\/["']\s*\)\s*&&\s*!\s*.*\.startsWith\s*\(\s*["']\/\/["']\s*\)/,
  /\.startswith\s*\(\s*["']\/["']\s*\)\s+and\s+not\s+.*\.startswith\s*\(\s*["']\/\/["']\s*\)/,
  /\.startsWith\s*\(\s*["']\/["']\s*\)/,
  /\.startswith\s*\(\s*["']\/["']\s*\)/,
  // Helper / library validations
  /\bis_safe_url\s*\(/,
  /\burl_has_allowed_host_and_scheme\s*\(/,
  /\b(?:is_valid_url|isValidRedirect|isSafeRedirect|isAllowedRedirect|validateRedirect|isAllowedUrl)\s*\(/,
  // URL parsing host verification
  /\burlparse\s*\(.*?\)\s*\.netloc/,
  /\bnew\s+URL\s*\(.*?\)\s*\.(?:hostname|host)/,
  /\bparsed\.(?:hostname|host|netloc)\b/,
  // Regex relative path check
  /re\.(?:match|search)\s*\(\s*r?["']\^\/\[\^/,
  /\bvalidator\.isURL\s*\(/,
  /\bsanitizeUrl\s*\(/,
];

/** Window radius to inspect for assignments and validation steps */
const CONTEXT_WINDOW_SIZE = 30;

function isCommentLine(line: string, isPython: boolean): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (isPython) {
    return trimmed.startsWith("#");
  }
  return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
}

function isImportLine(line: string): boolean {
  const trimmed = line.trim();
  return (
    trimmed.startsWith("import ") ||
    trimmed.startsWith("from ") ||
    trimmed.startsWith("export ") ||
    (trimmed.startsWith("const ") && trimmed.includes("require("))
  );
}

/** Check if argument is a safe constant literal or safe path template */
function isConstantOrSafeLiteral(arg: string, isPython: boolean): boolean {
  const trimmed = arg.trim();
  if (!trimmed) return false;

  // Simple string literal: "/home", 'https://trusted.corp.com', etc.
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return true;
  }

  // Number literal: e.g. status code
  if (/^\d{3}$/.test(trimmed)) {
    return true;
  }

  // Safe JS template string starting with a fixed single slash path: `/users/${id}`
  if (!isPython && trimmed.startsWith("`")) {
    if (/^`\/[a-zA-Z0-9_\-\/]+(?:\$\{[^}]+\}[a-zA-Z0-9_\-\/]*)*`$/.test(trimmed)) {
      return true;
    }
  }

  // Safe Python f-string starting with fixed single slash path: f"/users/{id}"
  if (isPython && (trimmed.startsWith('f"') || trimmed.startsWith("f'"))) {
    if (/^f["']\/[a-zA-Z0-9_\-\/]+(?:\{[^}]+\}[a-zA-Z0-9_\-\/]*)*["']$/.test(trimmed)) {
      return true;
    }
  }

  return false;
}

/** Extracts target argument string from a redirect call snippet */
function extractRedirectTargetArg(
  line: string,
  isPython: boolean,
): { targetArg: string; fullSnippet: string } | null {
  const trimmed = line.trim();

  // Python Sinks
  if (isPython) {
    // RedirectResponse(url=target, ...) or RedirectResponse(target, ...)
    const redirectRespMatch = line.match(/\bRedirectResponse\s*\(\s*(?:url\s*=\s*)?([^,)]+)/);
    if (redirectRespMatch) {
      return { targetArg: redirectRespMatch[1].trim(), fullSnippet: trimmed };
    }

    // HttpResponseRedirect(target) or HttpResponsePermanentRedirect(target)
    const httpRespMatch = line.match(
      /\bHttpResponse(?:Permanent)?Redirect\s*\(\s*(?:redirect_to\s*=\s*)?([^,)]+)/,
    );
    if (httpRespMatch) {
      return { targetArg: httpRespMatch[1].trim(), fullSnippet: trimmed };
    }

    // redirect(target) or redirect(to=target)
    const pyRedirectMatch = line.match(
      /(?:^|[^\w])(?:flask\.)?redirect\s*\(\s*(?:to\s*=\s*)?([^,)]+)/,
    );
    if (pyRedirectMatch) {
      return { targetArg: pyRedirectMatch[1].trim(), fullSnippet: trimmed };
    }
  } else {
    // JavaScript / TypeScript Sinks
    // res.redirect(target) or res.redirect(302, target) or res.redirect(target, 302)
    const jsResRedirectMatch = line.match(/\b(?:res|response|Response)\s*\.\s*redirect\s*\((.*)\)/);
    if (jsResRedirectMatch) {
      const inside = jsResRedirectMatch[1].trim();
      const parts = splitTopLevelArgs(inside);
      if (parts.length === 1) {
        return { targetArg: parts[0].trim(), fullSnippet: trimmed };
      }
      if (parts.length >= 2) {
        // Express supports res.redirect(status, url) or res.redirect(url, status)
        if (/^\d{3}$/.test(parts[0].trim())) {
          return { targetArg: parts[1].trim(), fullSnippet: trimmed };
        }
        return { targetArg: parts[0].trim(), fullSnippet: trimmed };
      }
    }

    // redirect(target) (e.g. Next.js / Remix)
    const standaloneRedirectMatch = line.match(/(?:^|[^\w$])redirect\s*\((.*)\)/);
    if (standaloneRedirectMatch) {
      const inside = standaloneRedirectMatch[1].trim();
      const parts = splitTopLevelArgs(inside);
      if (parts.length > 0) {
        return { targetArg: parts[0].trim(), fullSnippet: trimmed };
      }
    }
  }

  return null;
}

/** Splits function call arguments by top-level commas (ignoring nested parens/brackets) */
function splitTopLevelArgs(input: string): string[] {
  const result: string[] = [];
  let current = "";
  let depth = 0;
  let inQuote: string | null = null;

  for (let i = 0; i < input.length; i++) {
    const char = input[i];

    if (inQuote) {
      current += char;
      if (char === inQuote && input[i - 1] !== "\\") {
        inQuote = null;
      }
      continue;
    }

    if (char === '"' || char === "'" || char === "`") {
      inQuote = char;
      current += char;
      continue;
    }

    if (char === "(" || char === "{" || char === "[") {
      depth++;
      current += char;
      continue;
    }

    if (char === ")" || char === "}" || char === "]") {
      depth--;
      current += char;
      continue;
    }

    if (char === "," && depth === 0) {
      result.push(current);
      current = "";
      continue;
    }

    current += char;
  }

  if (current.trim()) {
    result.push(current);
  }

  return result;
}

/** Checks whether a text block contains a visible validation step for a variable or URL */
function hasVisibleValidation(contextLines: string[], targetVar?: string): boolean {
  const combined = contextLines.join("\n");

  for (const pattern of VALIDATION_PATTERNS) {
    if (pattern.test(combined)) {
      return true;
    }
  }

  if (targetVar) {
    // Check if targetVar is checked against constant: if (target === "/dashboard")
    const equalityRegex = new RegExp(`\\b${targetVar}\\s*(?:===|==)\\s*['"]`);
    if (equalityRegex.test(combined)) {
      return true;
    }

    // Check if targetVar is checked in an allowlist Set/Array: allowed.has(targetVar)
    const setHasRegex = new RegExp(`\\b\\w+\\.(?:has|includes)\\s*\\(\\s*${targetVar}\\s*\\)`);
    if (setHasRegex.test(combined)) {
      return true;
    }
  }

  return false;
}

/**
 * Checks whether the preceding lines assign user request input into the target variable,
 * or whether the surrounding function defines it as a FastAPI/route parameter.
 */
function isUserControlledVariable(
  targetVar: string,
  contextLines: string[],
  isPython: boolean,
): boolean {
  if (!targetVar || !/^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(targetVar)) {
    return false;
  }

  const cleanVar = targetVar.trim();

  // Check preceding assignment statements
  for (const line of contextLines) {
    const trimmed = line.trim();
    if (isCommentLine(trimmed, isPython)) continue;

    if (isPython) {
      // Python assignment: target = request.args.get(...) or target = request.GET.get(...)
      const assignMatch = trimmed.match(new RegExp(`^${cleanVar}\\s*=\\s*(.+)`));
      if (assignMatch) {
        const rhs = assignMatch[1];
        if (PY_DIRECT_INPUT_PATTERNS.some((p) => p.test(rhs))) {
          return true;
        }
      }

      // FastAPI route parameter definition: def endpoint(..., next: str, ...) or next: str = Query(...)
      const defMatch = trimmed.match(
        new RegExp(`(?:def\\s+\\w+\\s*\\(|,\\s*)${cleanVar}\\s*:\\s*(?:str|Optional\\[str\\])`),
      );
      if (defMatch) {
        return true;
      }
    } else {
      // JS assignment: const target = req.query.next
      const jsAssignMatch = trimmed.match(
        new RegExp(`(?:const|let|var)\\s+${cleanVar}\\s*=\\s*(.+)`),
      );
      if (jsAssignMatch) {
        const rhs = jsAssignMatch[1];
        if (JS_DIRECT_INPUT_PATTERNS.some((p) => p.test(rhs))) {
          return true;
        }
      }

      // Destructuring: const { next } = req.query
      const destructMatch = trimmed.match(
        new RegExp(`(?:const|let|var)\\s*\\{[^}]*\\b${cleanVar}\\b[^}]*\\}\\s*=\\s*(.+)`),
      );
      if (destructMatch) {
        const rhs = destructMatch[1];
        if (JS_DIRECT_INPUT_PATTERNS.some((p) => p.test(rhs))) {
          return true;
        }
      }
    }
  }

  // If the variable name itself is a common redirect param and appears in the context without being a hardcoded constant
  if (REDIRECT_PARAM_NAMES.has(cleanVar.toLowerCase())) {
    for (const line of contextLines) {
      const trimmed = line.trim();
      if (isCommentLine(trimmed, isPython)) continue;

      if (isPython) {
        if (PY_DIRECT_INPUT_PATTERNS.some((p) => p.test(trimmed) && trimmed.includes(cleanVar))) {
          return true;
        }
        if (new RegExp(`(?:def\\s+\\w+\\s*\\(|,\\s*)${cleanVar}\\b`).test(trimmed)) {
          return true;
        }
      } else {
        if (JS_DIRECT_INPUT_PATTERNS.some((p) => p.test(trimmed) && trimmed.includes(cleanVar))) {
          return true;
        }
      }
    }
  }

  return false;
}

/**
 * Scans analyzed lines for Open Redirect vulnerabilities (CWE-601).
 */
export function scanLinesForOpenRedirect(
  lines: AnalyzedLine[],
  filename: string,
): OpenRedirectRuleFinding[] {
  const ext = filename.toLowerCase();
  const isPython = ext.endsWith(".py");
  const isJsOrTs =
    ext.endsWith(".js") ||
    ext.endsWith(".ts") ||
    ext.endsWith(".jsx") ||
    ext.endsWith(".tsx") ||
    ext.endsWith(".mjs") ||
    ext.endsWith(".cjs");

  if (!isPython && !isJsOrTs) {
    return [];
  }

  const findings: OpenRedirectRuleFinding[] = [];
  const sinkPatterns = isPython ? PY_REDIRECT_SINKS : JS_REDIRECT_SINKS;
  const directInputPatterns = isPython ? PY_DIRECT_INPUT_PATTERNS : JS_DIRECT_INPUT_PATTERNS;

  for (let i = 0; i < lines.length; i++) {
    const item = lines[i];
    const lineText = item.content;

    // In diff mode, only flag lines added by the PR
    if (item.kind && item.kind !== "added") {
      continue;
    }

    if (isCommentLine(lineText, isPython) || isImportLine(lineText)) {
      continue;
    }

    // Check if line contains a redirect sink call
    const matchesSink = sinkPatterns.some((pattern) => pattern.test(lineText));
    if (!matchesSink) {
      continue;
    }

    const redirectInfo = extractRedirectTargetArg(lineText, isPython);
    if (!redirectInfo) {
      continue;
    }

    const { targetArg, fullSnippet } = redirectInfo;

    // 1. If target is a constant literal or safe path template, it is safe
    if (isConstantOrSafeLiteral(targetArg, isPython)) {
      continue;
    }

    // Window of preceding lines to inspect for validation and variable origin
    const windowStart = Math.max(0, i - CONTEXT_WINDOW_SIZE);
    const windowLines = lines.slice(windowStart, i + 1).map((l) => l.content);

    // 2. Check if direct user request input is passed into redirect
    const isDirectInput = directInputPatterns.some((p) => p.test(targetArg));

    if (isDirectInput) {
      // Check if surrounded by a visible validation check
      if (hasVisibleValidation(windowLines)) {
        continue;
      }

      findings.push({
        ruleId: OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT,
        cwe: "CWE-601",
        severity: "HIGH",
        type: "Open Redirect",
        fileLocation: filename,
        lineStart: item.number,
        lineEnd: item.number,
        snippet: fullSnippet,
        description:
          "URL Redirection to Untrusted Site ('Open Redirect') detected. Request input is passed directly to redirect without validation.",
        oneLineFix:
          "Validate redirect URL against an allowlist or restrict to relative paths starting with a single '/'.",
        remediation:
          "Ensure redirects only allow relative paths starting with a single '/' (e.g. target.startsWith('/') && !target.startsWith('//')) or validate the destination URL against an allowlist of trusted domains.",
      });
      continue;
    }

    // 3. Check if targetArg is a variable tracking back to user input
    const isTaintedVar = isUserControlledVariable(targetArg, windowLines, isPython);

    if (isTaintedVar) {
      // Check if variable has been validated in the window
      if (hasVisibleValidation(windowLines, targetArg)) {
        continue;
      }

      findings.push({
        ruleId: OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT,
        cwe: "CWE-601",
        severity: "HIGH",
        type: "Open Redirect",
        fileLocation: filename,
        lineStart: item.number,
        lineEnd: item.number,
        snippet: fullSnippet,
        description: `URL Redirection to Untrusted Site ('Open Redirect') detected. Redirect target '${targetArg}' originates from request input without visible validation.`,
        oneLineFix:
          "Validate redirect URL against an allowlist or restrict to relative paths starting with a single '/'.",
        remediation:
          "Ensure redirects only allow relative paths starting with a single '/' (e.g. target.startsWith('/') && !target.startsWith('//')) or validate the destination URL against an allowlist of trusted domains.",
      });
    }
  }

  return findings;
}

/**
 * Scan source text or patch of a file for open redirect vulnerabilities.
 */
export function scanSourceForOpenRedirect(
  sourceOrPatch: string,
  filename: string,
): OpenRedirectRuleFinding[] {
  if (!sourceOrPatch) return [];

  let lines: AnalyzedLine[];
  if (sourceOrPatch.includes("@@")) {
    const parsed = parseUnifiedPatch(sourceOrPatch);
    lines = parsed.lines.map((l) => ({
      number: l.number,
      content: l.content,
      kind: l.kind,
    }));
  } else {
    lines = sourceOrPatch.split(/\r?\n/).map((content, idx) => ({
      number: idx + 1,
      content,
    }));
  }

  return scanLinesForOpenRedirect(lines, filename);
}

/**
 * Scan a single FileChange for open redirect vulnerabilities and return ScanFinding[].
 */
export function scanFileWithOpenRedirectRules(
  file: FileChange,
  options: OpenRedirectRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has(OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT) ||
    disabledSet.has("open-redirect") ||
    disabledSet.has("openRedirect")
  ) {
    return [];
  }

  const raw = file.patch || file.content;
  if (!raw || !raw.trim()) return [];

  const rawFindings = scanSourceForOpenRedirect(raw, file.filename);
  const repositoryId = options.repositoryId || "default-repo";

  return rawFindings.map((finding) => {
    const standardFp = computeFingerprint(
      repositoryId,
      file.filename,
      "Open Redirect",
      finding.snippet,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      file.filename,
      "Open Redirect",
      finding.snippet,
    );

    return {
      type: "Open Redirect",
      severity: finding.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic Open Redirect rule: ${finding.ruleId}`,
      description: `[${finding.ruleId}] (${finding.cwe}) ${finding.description} Fix: ${finding.oneLineFix}`,
      fileLocation: file.filename,
      lineStart: finding.lineStart,
      lineEnd: finding.lineEnd,
      codeSnippet: finding.snippet,
      remediation: finding.remediation,
      matchedSignatures: [finding.ruleId],
      cwe: finding.cwe,
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
    };
  });
}

/**
 * Runs deterministic open redirect security rules across all modified files (#2161).
 */
export function runOpenRedirectRules(
  files: FileChange[],
  options: OpenRedirectRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has(OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT) ||
    disabledSet.has("open-redirect") ||
    disabledSet.has("openRedirect")
  ) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithOpenRedirectRules(file, options));
  }

  return findings;
}

import { analyzeOpenRedirectHardening } from "./open-redirect-hardening";
export { analyzeOpenRedirectHardening } from "./open-redirect-hardening";

export function runOpenRedirectHardeningRules(
  files: FileChange[],
  repositoryId?: string,
): ScanFinding[] {
  return analyzeOpenRedirectHardening(files, repositoryId);
}
