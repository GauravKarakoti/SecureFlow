/**
 * Deterministic Server-Side Request Forgery (SSRF) Security Rules (#2162)
 *
 * Detects CWE-918 SSRF sinks in JavaScript/TypeScript and Python:
 * - JavaScript: fetch(), axios(), axios.get/post/request(), http.get/request(), https.get/request(), got()
 * - Python: requests.get/post/request(), httpx.get/post/request(), urllib.request.urlopen()
 *
 * Flags HTTP client calls where the destination URL is derived directly or
 * indirectly from request input with no visible host validation or private-address check.
 *
 * Reports the sink call name, the likely source variable, line number, snippet, and remediation.
 */

import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import type { Severity } from "@/lib/severity";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export const SSRF_RULE_IDS = {
  SSRF: "SEC_SSRF",
} as const;

export type SsrfRuleId = (typeof SSRF_RULE_IDS)[keyof typeof SSRF_RULE_IDS];

export interface SsrfRuleFinding {
  ruleId: SsrfRuleId;
  cwe: "CWE-918";
  severity: Severity;
  type: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  sinkCall: string;
  sourceVariable: string;
  snippet: string;
  description: string;
  oneLineFix: string;
  remediation: string;
}

export interface SsrfRuleOptions {
  enabled?: boolean;
  disabledRules?: string[];
  repositoryId?: string;
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind?: "added" | "context";
}

/** HTTP client sink patterns for JavaScript / TypeScript */
const JS_SSRF_SINKS: { name: string; regex: RegExp }[] = [
  { name: "axios.get", regex: /\baxios\s*\.\s*get\s*\(/ },
  { name: "axios.post", regex: /\baxios\s*\.\s*post\s*\(/ },
  { name: "axios.request", regex: /\baxios\s*\.\s*request\s*\(/ },
  { name: "axios", regex: /\baxios\s*\(/ },
  { name: "fetch", regex: /(?:^|[^\w$])(?:globalThis\.)?fetch\s*\(/ },
  { name: "http.get", regex: /\bhttp\s*\.\s*get\s*\(/ },
  { name: "http.request", regex: /\bhttp\s*\.\s*request\s*\(/ },
  { name: "https.get", regex: /\bhttps\s*\.\s*get\s*\(/ },
  { name: "https.request", regex: /\bhttps\s*\.\s*request\s*\(/ },
  { name: "got", regex: /\bgot\s*(?:\.\s*(?:get|post))?\s*\(/ },
];

/** HTTP client sink patterns for Python */
const PY_SSRF_SINKS: { name: string; regex: RegExp }[] = [
  { name: "requests.get", regex: /\brequests\s*\.\s*get\s*\(/ },
  { name: "requests.post", regex: /\brequests\s*\.\s*post\s*\(/ },
  { name: "requests.request", regex: /\brequests\s*\.\s*request\s*\(/ },
  { name: "requests.put", regex: /\brequests\s*\.\s*put\s*\(/ },
  { name: "httpx.get", regex: /\bhttpx\s*\.\s*get\s*\(/ },
  { name: "httpx.post", regex: /\bhttpx\s*\.\s*post\s*\(/ },
  { name: "httpx.request", regex: /\bhttpx\s*\.\s*request\s*\(/ },
  { name: "client.get", regex: /\bclient\s*\.\s*get\s*\(/ },
  { name: "client.post", regex: /\bclient\s*\.\s*post\s*\(/ },
  { name: "session.get", regex: /\bsession\s*\.\s*get\s*\(/ },
  { name: "urllib.request.urlopen", regex: /\burllib\s*\.\s*request\s*\.\s*urlopen\s*\(/ },
];

/** Direct request input patterns */
const JS_DIRECT_INPUT_PATTERNS = [
  /\breq(?:uest)?\s*\.\s*(?:query|body|params)\b/,
  /\breq(?:uest)?\s*\.\s*param\s*\(/,
  /\bsearchParams\s*\.\s*get\s*\(/,
  /\bnew\s+URL\s*\(.*?\)\s*\.\s*searchParams\b/,
];

const PY_DIRECT_INPUT_PATTERNS = [
  /\brequest\s*\.\s*(?:args|form|values|json|data|GET|POST)\b/,
  /\b(?:request\.)?query_params\b/,
];

/** Parameter / variable names commonly carrying fetch URLs */
const SSRF_PARAM_NAMES = new Set([
  "url",
  "target_url",
  "targeturl",
  "target",
  "webhook",
  "webhook_url",
  "webhookurl",
  "image_url",
  "imageurl",
  "feed",
  "feed_url",
  "feedurl",
  "endpoint",
  "link",
  "uri",
  "dest",
  "destination",
  "remote_url",
  "remoteurl",
]);

/** Visible validation / private-range check indicators */
const VALIDATION_PATTERNS = [
  // Allowlists
  /\b(?:ALLOWED|ALLOWED_HOSTS|ALLOWED_DOMAINS|ALLOWED_URLS|ALLOWED_WEBHOOKS|SAFE_URLS|ALLOWLIST|WHITELIST|allowlist|whitelist|trusted_domains|TRUSTED_HOSTS|SAFE_DOMAINS)\b/,
  /\.(?:includes|has)\s*\(/,
  /\bin\s+(?:ALLOWED|allowlist|whitelist|trusted|allowed_hosts|allowed_urls|SAFE_URLS)/i,
  // Helper / validation libraries
  /\b(?:is_safe_url|isValidUrl|isAllowedUrl|isAllowedHost|validateUrl|is_valid_url|is_allowed_url|isSafeUrl)\s*\(/,
  /\b(?:isPrivateIP|is_private_ip|blockPrivateIPs|ssrfFilter|validateHost|checkPrivateAddress)\s*\(/,
  // Private IP checks / cloud metadata
  /\bipaddress\s*\.\s*ip_address\b/,
  /\.(?:is_private|is_loopback|is_link_local|is_reserved)\b/,
  /169\.254\.169\.254/,
  /127\.0\.0\.1/,
  /\b(?:PRIVATE_IPS|PRIVATE_RANGES|BLOCKED_RANGES)\b/,
  // URL host checks
  /\burlparse\s*\(.*?\)\s*\.netloc/,
  /\bnew\s+URL\s*\(.*?\)\s*\.(?:hostname|host)/,
  /\bparsed\.(?:hostname|host|netloc)\b/,
];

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

/** Check if argument is a safe constant literal or safe origin template */
function isConstantOrSafeOrigin(arg: string, isPython: boolean): boolean {
  const trimmed = arg.trim();
  if (!trimmed) return false;

  // Simple string literal: "https://api.github.com/...", etc.
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return true;
  }

  // Safe JS template string starting with fixed scheme and hostname: `https://api.github.com/${path}`
  if (!isPython && trimmed.startsWith("`") && trimmed.endsWith("`")) {
    if (
      /^`https?:\/\/[a-zA-Z0-9_\-\.]+(?::\d+)?\/[a-zA-Z0-9_\-\/\.]*(?:\$\{[^}]+\}[a-zA-Z0-9_\-\/\.]*)*`$/.test(
        trimmed,
      )
    ) {
      return true;
    }
    // Also relative constant path: `/api/v1/${endpoint}`
    if (/^`\/[a-zA-Z0-9_\-\/\.]*(?:\$\{[^}]+\}[a-zA-Z0-9_\-\/\.]*)*`$/.test(trimmed)) {
      return true;
    }
  }

  // Safe Python f-string starting with fixed scheme and hostname: f"https://api.github.com/{path}"
  if (isPython && (trimmed.startsWith('f"') || trimmed.startsWith("f'"))) {
    if (
      /^f["']https?:\/\/[a-zA-Z0-9_\-\.]+(?::\d+)?\/[a-zA-Z0-9_\-\/\.]*(?:\{[^}]+\}[a-zA-Z0-9_\-\/\.]*)*["']$/.test(
        trimmed,
      )
    ) {
      return true;
    }
    if (/^f["']\/[a-zA-Z0-9_\-\/\.]*(?:\{[^}]+\}[a-zA-Z0-9_\-\/\.]*)*["']$/.test(trimmed)) {
      return true;
    }
  }

  return false;
}

/** Extracts target URL argument and sink call name */
function extractSinkCallInfo(
  line: string,
  sinks: { name: string; regex: RegExp }[],
): { sinkName: string; targetArg: string; fullSnippet: string } | null {
  for (const sink of sinks) {
    if (sink.regex.test(line)) {
      // Find the opening parenthesis for this sink
      const match = line.match(sink.regex);
      if (!match) continue;

      const callIndex = line.indexOf(match[0]);
      const openParenIndex = callIndex + match[0].length - 1;
      const insideArgs = line.slice(openParenIndex + 1);

      const targetArg = extractFirstArg(insideArgs);
      if (targetArg) {
        return {
          sinkName: `${sink.name}()`,
          targetArg: targetArg.trim(),
          fullSnippet: line.trim(),
        };
      }
    }
  }

  return null;
}

/** Extracts the first top-level argument from inside function parentheses */
function extractFirstArg(input: string): string {
  let depth = 0;
  let inQuote: string | null = null;
  let result = "";

  for (let i = 0; i < input.length; i++) {
    const char = input[i];

    if (inQuote) {
      result += char;
      if (char === inQuote && input[i - 1] !== "\\") {
        inQuote = null;
      }
      continue;
    }

    if (char === '"' || char === "'" || char === "`") {
      inQuote = char;
      result += char;
      continue;
    }

    if (char === "(" || char === "{" || char === "[") {
      depth++;
      result += char;
      continue;
    }

    if (char === ")" || char === "}" || char === "]") {
      if (depth === 0) {
        break;
      }
      depth--;
      result += char;
      continue;
    }

    if (char === "," && depth === 0) {
      break;
    }

    result += char;
  }

  // Handle named kwargs in Python: url=target_url
  const trimmed = result.trim();
  const kwargMatch = trimmed.match(/^url\s*=\s*(.+)/);
  if (kwargMatch) {
    return kwargMatch[1].trim();
  }

  return trimmed;
}

/** Checks whether context contains visible host validation or private IP blocking */
function hasVisibleSsrfValidation(contextLines: string[], targetVar?: string): boolean {
  const combined = contextLines.join("\n");

  for (const pattern of VALIDATION_PATTERNS) {
    if (pattern.test(combined)) {
      return true;
    }
  }

  if (targetVar) {
    const equalityRegex = new RegExp(`\\b${targetVar}\\s*(?:===|==)\\s*['"]`);
    if (equalityRegex.test(combined)) {
      return true;
    }
    const collectionCheck = new RegExp(`\\b\\w+\\.(?:has|includes)\\s*\\(\\s*${targetVar}\\s*\\)`);
    if (collectionCheck.test(combined)) {
      return true;
    }
  }

  return false;
}

/**
 * Checks if targetVar is derived from user request input or is a route parameter.
 */
function isUserControlledVariable(
  targetVar: string,
  contextLines: string[],
  isPython: boolean,
): { isUserControlled: boolean; likelySource: string } {
  if (!targetVar || !/^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(targetVar)) {
    return { isUserControlled: false, likelySource: targetVar };
  }

  const cleanVar = targetVar.trim();
  const requestDerivedVars = new Set<string>();

  for (const line of contextLines) {
    const trimmed = line.trim();
    if (isCommentLine(trimmed, isPython)) continue;

    if (isPython) {
      // Direct assignment: target = request.json.get(...) or target = request.args.get(...)
      const assignMatch = trimmed.match(/^([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(.+)/);
      if (assignMatch) {
        const lhs = assignMatch[1];
        const rhs = assignMatch[2];
        if (PY_DIRECT_INPUT_PATTERNS.some((p) => p.test(rhs))) {
          if (lhs === cleanVar) {
            return { isUserControlled: true, likelySource: cleanVar };
          }
          requestDerivedVars.add(lhs);
        } else if (
          Array.from(requestDerivedVars).some((v) =>
            new RegExp(`\\b${v}\\s*(?:\\.get|\\s*\\[)`).test(rhs),
          )
        ) {
          if (lhs === cleanVar) {
            return { isUserControlled: true, likelySource: cleanVar };
          }
          requestDerivedVars.add(lhs);
        }
      }

      // FastAPI / Python function signature: def webhook(url: str): or def proxy(target_url: str = Query(...)):
      const funcParamMatch = trimmed.match(
        new RegExp(`(?:def\\s+\\w+\\s*\\(|,\\s*)${cleanVar}\\s*:\\s*(?:str|Optional\\[str\\])`),
      );
      if (funcParamMatch) {
        return { isUserControlled: true, likelySource: cleanVar };
      }
    } else {
      // JS assignment: const targetUrl = req.body.url
      const jsAssignMatch = trimmed.match(
        /(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(.+)/,
      );
      if (jsAssignMatch) {
        const lhs = jsAssignMatch[1];
        const rhs = jsAssignMatch[2];
        if (JS_DIRECT_INPUT_PATTERNS.some((p) => p.test(rhs))) {
          if (lhs === cleanVar) {
            return { isUserControlled: true, likelySource: cleanVar };
          }
          requestDerivedVars.add(lhs);
        } else if (
          Array.from(requestDerivedVars).some((v) => new RegExp(`\\b${v}\\s*(?:\\.|\\[)`).test(rhs))
        ) {
          if (lhs === cleanVar) {
            return { isUserControlled: true, likelySource: cleanVar };
          }
          requestDerivedVars.add(lhs);
        }
      }

      // Destructuring: const { url } = req.body
      const destructMatch = trimmed.match(
        new RegExp(`(?:const|let|var)\\s*\\{[^}]*\\b${cleanVar}\\b[^}]*\\}\\s*=\\s*(.+)`),
      );
      if (destructMatch) {
        const rhs = destructMatch[1];
        if (JS_DIRECT_INPUT_PATTERNS.some((p) => p.test(rhs))) {
          return { isUserControlled: true, likelySource: cleanVar };
        }
      }
    }
  }

  // If variable name itself suggests a dynamic URL parameter and appears in the context without being a constant
  if (SSRF_PARAM_NAMES.has(cleanVar.toLowerCase())) {
    const hasRequestInputInContext = contextLines.some((l) =>
      isPython
        ? PY_DIRECT_INPUT_PATTERNS.some((p) => p.test(l))
        : JS_DIRECT_INPUT_PATTERNS.some((p) => p.test(l)),
    );

    if (hasRequestInputInContext || requestDerivedVars.size > 0) {
      return { isUserControlled: true, likelySource: cleanVar };
    }

    for (const line of contextLines) {
      const trimmed = line.trim();
      if (isCommentLine(trimmed, isPython)) continue;

      if (isPython) {
        if (new RegExp(`(?:def\\s+\\w+\\s*\\(|,\\s*)${cleanVar}\\b`).test(trimmed)) {
          return { isUserControlled: true, likelySource: cleanVar };
        }
      }
    }
  }

  return { isUserControlled: false, likelySource: cleanVar };
}

/**
 * Scans analyzed lines for Server-Side Request Forgery (SSRF) vulnerabilities (CWE-918).
 */
export function scanLinesForSsrf(lines: AnalyzedLine[], filename: string): SsrfRuleFinding[] {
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

  const findings: SsrfRuleFinding[] = [];
  const sinks = isPython ? PY_SSRF_SINKS : JS_SSRF_SINKS;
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

    const sinkInfo = extractSinkCallInfo(lineText, sinks);
    if (!sinkInfo) {
      continue;
    }

    const { sinkName, targetArg, fullSnippet } = sinkInfo;

    // 1. Constant literal or safe fixed-origin template is safe
    if (isConstantOrSafeOrigin(targetArg, isPython)) {
      continue;
    }

    const windowStart = Math.max(0, i - CONTEXT_WINDOW_SIZE);
    const windowLines = lines.slice(windowStart, i + 1).map((l) => l.content);

    // 2. Direct request input in HTTP client call
    const isDirectInput = directInputPatterns.some((p) => p.test(targetArg));

    if (isDirectInput) {
      if (hasVisibleSsrfValidation(windowLines)) {
        continue;
      }

      findings.push({
        ruleId: SSRF_RULE_IDS.SSRF,
        cwe: "CWE-918",
        severity: "HIGH",
        type: "Server-Side Request Forgery",
        fileLocation: filename,
        lineStart: item.number,
        lineEnd: item.number,
        sinkCall: sinkName,
        sourceVariable: targetArg,
        snippet: fullSnippet,
        description: `Server-Side Request Forgery (SSRF) detected. HTTP client sink '${sinkName}' called at line ${item.number} with direct request input '${targetArg}' without visible host validation or private-address check.`,
        oneLineFix:
          "Validate target URL against an allowlist and block private (RFC 1918) and link-local (169.254.169.254) addresses.",
        remediation:
          "Validate the target URL against an allowlist of permitted hostnames, block access to private (RFC 1918) and link-local / cloud metadata (169.254.169.254) IP addresses (including following redirects), and enforce short timeouts.",
      });
      continue;
    }

    // 3. Variable derived from request input
    const { isUserControlled, likelySource } = isUserControlledVariable(
      targetArg,
      windowLines,
      isPython,
    );

    if (isUserControlled) {
      if (hasVisibleSsrfValidation(windowLines, targetArg)) {
        continue;
      }

      findings.push({
        ruleId: SSRF_RULE_IDS.SSRF,
        cwe: "CWE-918",
        severity: "HIGH",
        type: "Server-Side Request Forgery",
        fileLocation: filename,
        lineStart: item.number,
        lineEnd: item.number,
        sinkCall: sinkName,
        sourceVariable: likelySource,
        snippet: fullSnippet,
        description: `Server-Side Request Forgery (SSRF) detected. HTTP client sink '${sinkName}' called at line ${item.number} with user-controlled URL from source variable '${likelySource}' without visible host validation or private-address check.`,
        oneLineFix:
          "Validate target URL against an allowlist and block private (RFC 1918) and link-local (169.254.169.254) addresses.",
        remediation:
          "Validate the target URL against an allowlist of permitted hostnames, block access to private (RFC 1918) and link-local / cloud metadata (169.254.169.254) IP addresses (including following redirects), and enforce short timeouts.",
      });
    }
  }

  return findings;
}

/**
 * Scan source text or unified diff patch of a file for SSRF vulnerabilities.
 */
export function scanSourceForSsrf(sourceOrPatch: string, filename: string): SsrfRuleFinding[] {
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

  return scanLinesForSsrf(lines, filename);
}

/**
 * Scan a single FileChange for SSRF vulnerabilities and return ScanFinding[].
 */
export function scanFileWithSsrfRules(
  file: FileChange,
  options: SsrfRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has(SSRF_RULE_IDS.SSRF) ||
    disabledSet.has("ssrf") ||
    disabledSet.has("ssrfRules")
  ) {
    return [];
  }

  const raw = file.patch || file.content;
  if (!raw || !raw.trim()) return [];

  const rawFindings = scanSourceForSsrf(raw, file.filename);
  const repositoryId = options.repositoryId || "default-repo";

  return rawFindings.map((finding) => {
    const standardFp = computeFingerprint(
      repositoryId,
      file.filename,
      "Server-Side Request Forgery",
      finding.snippet,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      file.filename,
      "Server-Side Request Forgery",
      finding.snippet,
    );

    return {
      type: "Server-Side Request Forgery",
      severity: finding.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic SSRF rule: ${finding.ruleId}`,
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
 * Runs deterministic SSRF security rules across all modified files (#2162).
 */
export function runSsrfSecurityRules(
  files: FileChange[],
  options: SsrfRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has(SSRF_RULE_IDS.SSRF) ||
    disabledSet.has("ssrf") ||
    disabledSet.has("ssrfRules")
  ) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithSsrfRules(file, options));
  }

  return findings;
}

import { analyzeSsrfHardening } from "./ssrf-hardening";
export { analyzeSsrfHardening } from "./ssrf-hardening";

export function runSsrfHardeningRules(
  files: FileChange[],
  repositoryId?: string,
): ScanFinding[] {
  return analyzeSsrfHardening(files, repositoryId);
}
