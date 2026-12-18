import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { addedLines, parseUnifiedPatch } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import type { Severity } from "@/lib/severity";

/**
 * Deterministic Frontend Browser Security Rules (#2851)
 *
 * Flags three client-side vulnerability families:
 * 1. Authentication tokens persisted in `localStorage` or `sessionStorage` (CWE-922)
 * 2. `postMessage(..., "*")` wildcard target origins and `message` handlers without origin checks (CWE-346)
 * 3. External/dynamic `target="_blank"` links or `window.open(..., "_blank")` missing `rel="noopener"` (CWE-1022)
 */

export const FRONTEND_SECURITY_RULE_IDS = {
  WEB_STORAGE_TOKEN: "SEC_FE_WEB_STORAGE_TOKEN",
  POSTMESSAGE_WILDCARD_ORIGIN: "SEC_FE_POSTMESSAGE_WILDCARD_ORIGIN",
  POSTMESSAGE_MISSING_ORIGIN_CHECK: "SEC_FE_POSTMESSAGE_MISSING_ORIGIN_CHECK",
  TARGET_BLANK_NOOPENER: "SEC_FE_TARGET_BLANK_NOOPENER",
} as const;

export type FrontendSecurityRuleId =
  (typeof FRONTEND_SECURITY_RULE_IDS)[keyof typeof FRONTEND_SECURITY_RULE_IDS];

export interface FrontendSecurityFinding {
  ruleId: FrontendSecurityRuleId;
  cwe: string;
  severity: Severity;
  type: "Security";
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  remediation: string;
}

export interface FrontendSecurityRuleOptions {
  repositoryId?: string;
  enabled?: boolean;
  disabledRules?: readonly string[];
}

const FRONTEND_EXTENSIONS = new Set([
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".mjs",
  ".cjs",
  ".mts",
  ".cts",
  ".html",
  ".htm",
  ".vue",
  ".svelte",
  ".astro",
]);

const REMEDIATIONS: Readonly<Record<FrontendSecurityRuleId, string>> = {
  [FRONTEND_SECURITY_RULE_IDS.WEB_STORAGE_TOKEN]: [
    "Do not store authentication tokens in `localStorage` or `sessionStorage`, which are readable by any XSS payload.",
    "Store session/auth tokens in `HttpOnly; Secure; SameSite=Lax` cookies managed by the server.",
    "",
    "Example:",
    "```ts",
    "// Vulnerable",
    '// localStorage.setItem("accessToken", response.token);',
    "",
    "// Secure: server sets HttpOnly cookie during login/exchange",
    'res.setHeader("Set-Cookie", "session=<token>; HttpOnly; Secure; SameSite=Lax; Path=/");',
    "```",
  ].join("\n"),
  [FRONTEND_SECURITY_RULE_IDS.POSTMESSAGE_WILDCARD_ORIGIN]: [
    'Avoid `"*"` as the `targetOrigin` argument to `postMessage()`, which broadcasts messages to any embedded origin.',
    "Specify the exact trusted recipient origin string or `window.location.origin`.",
    "",
    "Example:",
    "```ts",
    "// Vulnerable",
    '// targetWindow.postMessage(payload, "*");',
    "",
    "// Secure",
    'targetWindow.postMessage(payload, "https://app.example.com");',
    "```",
  ].join("\n"),
  [FRONTEND_SECURITY_RULE_IDS.POSTMESSAGE_MISSING_ORIGIN_CHECK]: [
    "Validate `event.origin` against an explicit trusted allowlist inside `message` event handlers before reading `event.data`.",
    "",
    "Example:",
    "```ts",
    "// Vulnerable: missing origin verification",
    '// window.addEventListener("message", (event) => handleMessage(event.data));',
    "",
    "// Secure",
    'const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);',
    'window.addEventListener("message", (event) => {',
    "  if (!ALLOWED_ORIGINS.has(event.origin)) return;",
    "  handleMessage(event.data);",
    "});",
    "```",
  ].join("\n"),
  [FRONTEND_SECURITY_RULE_IDS.TARGET_BLANK_NOOPENER]: [
    'Add `rel="noopener noreferrer"` to external or dynamic `target="_blank"` links (and `"noopener"` to `window.open(..., "_blank", "noopener")`) to prevent reverse tabnabbing (`window.opener` access).',
    "",
    "Example:",
    "```tsx",
    "// Vulnerable",
    '// <a href={externalUrl} target="_blank">External Docs</a>',
    "",
    "// Secure",
    '<a href={externalUrl} target="_blank" rel="noopener noreferrer">External Docs</a>',
    "```",
  ].join("\n"),
};

const NON_SENSITIVE_STORAGE_KEY_REGEX =
  /(?:theme|color[_-]?scheme|dark[_-]?mode|locale|lang(?:uage)?|time[_-]?zone|sidebar|collapsed|expanded|layout|view[_-]?mode|sort(?:ing)?|filter|page[_-]?(?:size|num|index|token)|next[_-]?page[_-]?token|cursor|onboarding|dismissed|banner|tour|font(?:size)?|a11y|accessibility|consent|recent[_-]?search|history|draft|pref(?:erence)?s?|settings?|ui[_-]?state|tab|volume|muted|design[_-]?token|color[_-]?token|token[_-]?count|max[_-]?tokens)/i;

const AUTH_TOKEN_KEY_REGEX =
  /(?:^|[_.-])(?:auth(?:entication)?|access|refresh|id|bearer|oauth|sso|jwt|api|client|session)[_.-]?(?:token|jwt|secret|credential|key)|^(?:token|jwt|auth|authToken|accessToken|refreshToken|idToken|sessionToken|sessionId|bearer|bearerToken|apiToken|csrfToken|xsrfToken|authorization|credentials?)$/i;

const AUTH_TOKEN_VALUE_REGEX =
  /(?:\b(?:access_?token|refresh_?token|id_?token|auth_?token|session_?token|bearer_?token|jwt_?token|jwt)\b|\b(?:res|resp|response|data|session|auth|user|account|credentials?)\.(?:token|jwt|accessToken|access_token|refreshToken|refresh_token|idToken|id_token|authToken)\b|["']Bearer\s+|["']eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/i;

const ORIGIN_VALIDATION_REGEX =
  /(?:\.\s*origin\b|origin\s*(?:===|!==|==|!=)|(?:allowedOrigins?|trustedOrigins?|validOrigins?|verifyOrigin|checkOrigin|isAllowedOrigin|validateOrigin)\b)/i;

const NON_CROSS_ORIGIN_RECEIVER_REGEX =
  /^(?:ws|socket|web[_-]?socket|port\d*|channel|bc|broadcast|worker|serviceWorker|mc)$/i;

const RELATIVE_INTERNAL_URL_REGEX = /^["'`](?:\/(?!\/)|\.\/|#|\?)/;

function isFrontendCandidateFile(filename: string): boolean {
  const lower = filename.toLowerCase();
  const dotIdx = lower.lastIndexOf(".");
  if (dotIdx >= 0 && FRONTEND_EXTENSIONS.has(lower.slice(dotIdx))) {
    return true;
  }
  const lang = detectFileLanguage(filename).language.toLowerCase();
  return (
    lang === "javascript" ||
    lang === "typescript" ||
    lang === "html" ||
    lang === "vue" ||
    lang === "svelte"
  );
}

function buildLineStarts(source: string): number[] {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function lineNumberAtOffset(lineStarts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return Math.max(1, hi + 1);
}

function isCommentedOffset(source: string, offset: number): boolean {
  const lineStart = source.lastIndexOf("\n", offset - 1) + 1;
  const prefix = source.slice(lineStart, offset).trimStart();
  return prefix.startsWith("//") || prefix.startsWith("*") || prefix.startsWith("<!--");
}

/**
 * Extracts balanced top-level arguments starting at the `(` index.
 */
function extractBalancedCall(
  source: string,
  openParenIndex: number,
): { args: string[]; endIndex: number } | null {
  if (source[openParenIndex] !== "(") return null;

  const args: string[] = [];
  let depth = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  let quote: string | null = null;
  let argStart = openParenIndex + 1;

  for (let i = openParenIndex; i < source.length; i++) {
    const ch = source[i];
    const prev = i > 0 ? source[i - 1] : "";

    if (quote) {
      if (ch === quote && prev !== "\\") {
        quote = null;
      }
      continue;
    }

    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      continue;
    }

    if (ch === "(") {
      depth++;
      continue;
    }
    if (ch === ")") {
      depth--;
      if (depth === 0) {
        const last = source.slice(argStart, i).trim();
        if (last || args.length > 0) {
          args.push(last);
        }
        return { args, endIndex: i };
      }
      continue;
    }

    if (ch === "{") braceDepth++;
    else if (ch === "}" && braceDepth > 0) braceDepth--;
    else if (ch === "[") bracketDepth++;
    else if (ch === "]" && bracketDepth > 0) bracketDepth--;
    else if (ch === "," && depth === 1 && braceDepth === 0 && bracketDepth === 0) {
      args.push(source.slice(argStart, i).trim());
      argStart = i + 1;
    }
  }

  return null;
}

function extractBalancedBraces(source: string, openBraceIndex: number): string | null {
  if (source[openBraceIndex] !== "{") return null;
  let depth = 0;
  let quote: string | null = null;

  for (let i = openBraceIndex; i < source.length; i++) {
    const ch = source[i];
    const prev = i > 0 ? source[i - 1] : "";
    if (quote) {
      if (ch === quote && prev !== "\\") {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) {
        return source.slice(openBraceIndex, i + 1);
      }
    }
  }
  return null;
}

function stripQuotes(expr: string): string {
  const trimmed = expr.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith("`") && trimmed.endsWith("`")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function collectLocalHandlerBodies(source: string): Map<string, { params: string; body: string }> {
  const map = new Map<string, { params: string; body: string }>();

  const fnDeclRegex = /\bfunction\s+([a-zA-Z_$][\w$]*)\s*\(([^)]*)\)\s*\{/g;
  let match: RegExpExecArray | null;
  while ((match = fnDeclRegex.exec(source)) !== null) {
    const openBrace = source.indexOf("{", match.index + match[0].length - 1);
    const body = extractBalancedBraces(source, openBrace);
    if (body) {
      map.set(match[1], { params: match[2].trim(), body });
    }
  }

  const varArrowRegex =
    /\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>\s*\{/g;
  while ((match = varArrowRegex.exec(source)) !== null) {
    const openBrace = source.indexOf("{", match.index + match[0].length - 1);
    const body = extractBalancedBraces(source, openBrace);
    if (body) {
      map.set(match[1], { params: match[2].trim(), body });
    }
  }

  return map;
}

function detectWebStorageTokenWrites(
  source: string,
  filename: string,
  lines: readonly string[],
  lineStarts: readonly number[],
): FrontendSecurityFinding[] {
  const findings: FrontendSecurityFinding[] = [];
  const seenLines = new Set<number>();

  const evaluateWrite = (
    offset: number,
    storageType: string,
    keyExpr: string,
    valueExpr: string,
  ) => {
    if (isCommentedOffset(source, offset)) return;
    const lineStart = lineNumberAtOffset(lineStarts, offset);
    if (seenLines.has(lineStart)) return;

    const cleanVal = valueExpr.trim();
    if (/^(?:""|''|``|null|undefined|false|true|0)$/.test(cleanVal)) {
      return;
    }

    const normalizedKey = stripQuotes(keyExpr);
    if (NON_SENSITIVE_STORAGE_KEY_REGEX.test(normalizedKey)) {
      return;
    }

    const isAuthKey = AUTH_TOKEN_KEY_REGEX.test(normalizedKey);
    const isAuthVal = AUTH_TOKEN_VALUE_REGEX.test(cleanVal);
    if (!isAuthKey && !isAuthVal) {
      return;
    }

    seenLines.add(lineStart);
    findings.push({
      ruleId: FRONTEND_SECURITY_RULE_IDS.WEB_STORAGE_TOKEN,
      cwe: "CWE-922",
      severity: "HIGH",
      type: "Security",
      fileLocation: filename,
      lineStart,
      lineEnd: lineStart,
      snippet: (lines[lineStart - 1] ?? "").trim(),
      description: `Authentication token written to ${storageType} (${normalizedKey || "token"}); browser web storage is accessible via XSS.`,
      remediation: REMEDIATIONS[FRONTEND_SECURITY_RULE_IDS.WEB_STORAGE_TOKEN],
    });
  };

  // 1. localStorage.setItem(key, val) / sessionStorage.setItem(key, val)
  const setItemRegex = /\b(?:(?:window|globalThis)\.)?(localStorage|sessionStorage)\.setItem\s*\(/g;
  let match: RegExpExecArray | null;
  while ((match = setItemRegex.exec(source)) !== null) {
    const openParen = source.indexOf("(", match.index + match[0].length - 1);
    const call = extractBalancedCall(source, openParen);
    if (call && call.args.length >= 2) {
      evaluateWrite(match.index, match[1], call.args[0], call.args[1]);
    }
  }

  // 2. Direct bracket/property assignment: localStorage["token"] = ... / localStorage.token = ...
  const bracketAssignRegex =
    /\b(?:(?:window|globalThis)\.)?(localStorage|sessionStorage)\[\s*([^\]\n]+)\s*\]\s*=(?!=)\s*([^\n;]+)/g;
  while ((match = bracketAssignRegex.exec(source)) !== null) {
    evaluateWrite(match.index, match[1], match[2], match[3]);
  }

  const propAssignRegex =
    /\b(?:(?:window|globalThis)\.)?(localStorage|sessionStorage)\.(?!setItem\b|getItem\b|removeItem\b|clear\b|key\b|length\b)([a-zA-Z_$][\w$]*)\s*=(?!=)\s*([^\n;]+)/g;
  while ((match = propAssignRegex.exec(source)) !== null) {
    evaluateWrite(match.index, match[1], match[2], match[3]);
  }

  return findings;
}

function detectPostMessageWildcardOrigin(
  source: string,
  filename: string,
  lines: readonly string[],
  lineStarts: readonly number[],
): FrontendSecurityFinding[] {
  const findings: FrontendSecurityFinding[] = [];
  const callRegex = /\bpostMessage\s*\(/g;
  let match: RegExpExecArray | null;

  while ((match = callRegex.exec(source)) !== null) {
    if (isCommentedOffset(source, match.index)) continue;
    const openParen = source.indexOf("(", match.index);
    const call = extractBalancedCall(source, openParen);
    if (!call || call.args.length < 2) continue;

    const targetOriginArg = call.args[1].trim();
    if (/^(?:"\*"|'\*'|`\*`)$/.test(targetOriginArg)) {
      const lineStart = lineNumberAtOffset(lineStarts, match.index);
      const lineEnd = lineNumberAtOffset(lineStarts, call.endIndex);
      findings.push({
        ruleId: FRONTEND_SECURITY_RULE_IDS.POSTMESSAGE_WILDCARD_ORIGIN,
        cwe: "CWE-346",
        severity: "HIGH",
        type: "Security",
        fileLocation: filename,
        lineStart,
        lineEnd,
        snippet: (lines[lineStart - 1] ?? "").trim(),
        description:
          'postMessage() uses wildcard targetOrigin "*", exposing payload data to any embedded frame origin.',
        remediation: REMEDIATIONS[FRONTEND_SECURITY_RULE_IDS.POSTMESSAGE_WILDCARD_ORIGIN],
      });
    }
  }

  return findings;
}

function inspectMessageHandlerExpression(
  handlerExpr: string,
  localHandlers: ReadonlyMap<string, { params: string; body: string }>,
): { hasOriginCheck: boolean; inspectsEvent: boolean } {
  const trimmed = handlerExpr.trim();

  // Case A: inline arrow or anonymous function: (e) => { ... } or function(e) { ... }
  const arrowMatch = /^(?:async\s*)?(?:\(([^)]*)\)|([a-zA-Z_$][\w$]*))\s*=>\s*([\s\S]+)$/.exec(
    trimmed,
  );
  if (arrowMatch) {
    const params = (arrowMatch[1] ?? arrowMatch[2] ?? "").trim();
    const body = arrowMatch[3];
    return {
      hasOriginCheck: ORIGIN_VALIDATION_REGEX.test(body),
      inspectsEvent: params.length > 0,
    };
  }

  const fnMatch = /^(?:async\s*)?function(?:\s+[a-zA-Z_$][\w$]*)?\s*\(([^)]*)\)\s*([\s\S]+)$/.exec(
    trimmed,
  );
  if (fnMatch) {
    return {
      hasOriginCheck: ORIGIN_VALIDATION_REGEX.test(fnMatch[2]),
      inspectsEvent: fnMatch[1].trim().length > 0,
    };
  }

  // Case B: reference to a named handler defined in the same file
  if (/^[a-zA-Z_$][\w$]*$/.test(trimmed)) {
    const resolved = localHandlers.get(trimmed);
    if (resolved) {
      return {
        hasOriginCheck: ORIGIN_VALIDATION_REGEX.test(resolved.body),
        inspectsEvent: resolved.params.length > 0,
      };
    }
  }

  return { hasOriginCheck: true, inspectsEvent: false };
}

function detectMessageHandlersWithoutOriginCheck(
  source: string,
  filename: string,
  lines: readonly string[],
  lineStarts: readonly number[],
): FrontendSecurityFinding[] {
  const findings: FrontendSecurityFinding[] = [];
  const localHandlers = collectLocalHandlerBodies(source);

  const nonWindowChannelVars = new Set<string>();
  const channelCtorRegex =
    /\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*new\s+(?:WebSocket|BroadcastChannel|MessageChannel|Worker|SharedWorker)\b/g;
  let ctorMatch: RegExpExecArray | null;
  while ((ctorMatch = channelCtorRegex.exec(source)) !== null) {
    nonWindowChannelVars.add(ctorMatch[1]);
  }

  // 1. addEventListener("message", handler)
  const addListenerRegex = /(?:([a-zA-Z_$][\w$.]*)\s*\.\s*)?addEventListener\s*\(/g;
  let match: RegExpExecArray | null;
  while ((match = addListenerRegex.exec(source)) !== null) {
    if (isCommentedOffset(source, match.index)) continue;
    const receiver = (match[1] ?? "").split(".").pop() ?? "";
    if (
      receiver &&
      (NON_CROSS_ORIGIN_RECEIVER_REGEX.test(receiver) || nonWindowChannelVars.has(receiver))
    ) {
      continue;
    }

    const openParen = source.indexOf("(", match.index);
    const call = extractBalancedCall(source, openParen);
    if (!call || call.args.length < 2) continue;

    if (stripQuotes(call.args[0]) !== "message") continue;

    const result = inspectMessageHandlerExpression(call.args[1], localHandlers);
    if (result.inspectsEvent && !result.hasOriginCheck) {
      const lineStart = lineNumberAtOffset(lineStarts, match.index);
      const lineEnd = lineNumberAtOffset(lineStarts, call.endIndex);
      findings.push({
        ruleId: FRONTEND_SECURITY_RULE_IDS.POSTMESSAGE_MISSING_ORIGIN_CHECK,
        cwe: "CWE-346",
        severity: "HIGH",
        type: "Security",
        fileLocation: filename,
        lineStart,
        lineEnd,
        snippet: (lines[lineStart - 1] ?? "").trim(),
        description:
          '"message" event listener processes cross-window messages without validating event.origin.',
        remediation: REMEDIATIONS[FRONTEND_SECURITY_RULE_IDS.POSTMESSAGE_MISSING_ORIGIN_CHECK],
      });
    }
  }

  // 2. window.onmessage = ... / globalThis.onmessage = ... / self.onmessage = ...
  const onmessageRegex = /\b(?:window|globalThis|self)\.onmessage\s*=\s*/g;
  while ((match = onmessageRegex.exec(source)) !== null) {
    if (isCommentedOffset(source, match.index)) continue;
    const exprStart = match.index + match[0].length;
    const braceIdx = source.indexOf("{", exprStart);
    const semiIdx = source.indexOf(";", exprStart);
    let exprEnd = semiIdx >= 0 ? semiIdx : source.length;
    if (braceIdx >= 0 && (semiIdx < 0 || braceIdx < semiIdx)) {
      const balanced = extractBalancedBraces(source, braceIdx);
      if (balanced) {
        exprEnd = braceIdx + balanced.length;
      }
    }

    const handlerExpr = source.slice(exprStart, exprEnd).trim();
    const result = inspectMessageHandlerExpression(handlerExpr, localHandlers);
    if (result.inspectsEvent && !result.hasOriginCheck) {
      const lineStart = lineNumberAtOffset(lineStarts, match.index);
      const lineEnd = lineNumberAtOffset(lineStarts, Math.min(exprEnd, source.length - 1));
      findings.push({
        ruleId: FRONTEND_SECURITY_RULE_IDS.POSTMESSAGE_MISSING_ORIGIN_CHECK,
        cwe: "CWE-346",
        severity: "HIGH",
        type: "Security",
        fileLocation: filename,
        lineStart,
        lineEnd,
        snippet: (lines[lineStart - 1] ?? "").trim(),
        description:
          "window.onmessage handler processes cross-window messages without validating event.origin.",
        remediation: REMEDIATIONS[FRONTEND_SECURITY_RULE_IDS.POSTMESSAGE_MISSING_ORIGIN_CHECK],
      });
    }
  }

  return findings;
}

function findTagEnd(source: string, tagOpenIdx: number): number {
  let quote: string | null = null;
  let jsxDepth = 0;

  for (let i = tagOpenIdx + 1; i < source.length; i++) {
    const ch = source[i];
    const prev = i > 0 ? source[i - 1] : "";
    if (quote) {
      if (ch === quote && prev !== "\\") {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "{") {
      jsxDepth++;
      continue;
    }
    if (ch === "}" && jsxDepth > 0) {
      jsxDepth--;
      continue;
    }
    if (ch === ">" && jsxDepth === 0) {
      return i;
    }
  }

  return -1;
}

function detectTargetBlankMissingNoopener(
  source: string,
  filename: string,
  lines: readonly string[],
  lineStarts: readonly number[],
): FrontendSecurityFinding[] {
  const findings: FrontendSecurityFinding[] = [];

  // 1. HTML / JSX anchor & link elements with target="_blank"
  const tagRegex = /<(?:a|Link|NavLink|area)\b/g;
  let match: RegExpExecArray | null;
  while ((match = tagRegex.exec(source)) !== null) {
    if (isCommentedOffset(source, match.index)) continue;
    const tagEnd = findTagEnd(source, match.index);
    if (tagEnd < 0) continue;

    const tagText = source.slice(match.index, tagEnd + 1);
    if (!/\btarget\s*=\s*(?:["']_blank["']|\{\s*["']_blank["']\s*\})/i.test(tagText)) {
      continue;
    }

    // Internal static relative href/to (e.g. "/docs", "#top", "./help") does not require noopener.
    const urlPropMatch = /\b(?:href|to)\s*=\s*(?:"([^"]*)"|'([^']*)'|\{([^}]+)\})/i.exec(tagText);
    if (urlPropMatch) {
      const staticVal = urlPropMatch[1] ?? urlPropMatch[2];
      const exprVal = urlPropMatch[3]?.trim();
      if (staticVal !== undefined && RELATIVE_INTERNAL_URL_REGEX.test(`"${staticVal}"`)) {
        continue;
      }
      if (exprVal && RELATIVE_INTERNAL_URL_REGEX.test(exprVal)) {
        continue;
      }
    }

    const relPropMatch = /\brel\s*=\s*(?:"([^"]*)"|'([^']*)'|\{([^}]+)\})/i.exec(tagText);
    if (relPropMatch) {
      const relStatic = relPropMatch[1] ?? relPropMatch[2];
      const relExpr = relPropMatch[3]?.trim();
      if (relStatic !== undefined && /\b(?:noopener|noreferrer)\b/i.test(relStatic)) {
        continue;
      }
      if (relExpr !== undefined) {
        const innerLiteral = stripQuotes(relExpr);
        const isLiteral =
          (relExpr.startsWith('"') && relExpr.endsWith('"')) ||
          (relExpr.startsWith("'") && relExpr.endsWith("'")) ||
          (relExpr.startsWith("`") && relExpr.endsWith("`"));
        if (!isLiteral || /\b(?:noopener|noreferrer)\b/i.test(innerLiteral)) {
          continue;
        }
      }
    }

    const lineStart = lineNumberAtOffset(lineStarts, match.index);
    const lineEnd = lineNumberAtOffset(lineStarts, tagEnd);
    findings.push({
      ruleId: FRONTEND_SECURITY_RULE_IDS.TARGET_BLANK_NOOPENER,
      cwe: "CWE-1022",
      severity: "MEDIUM",
      type: "Security",
      fileLocation: filename,
      lineStart,
      lineEnd,
      snippet: (lines[lineStart - 1] ?? "").trim(),
      description:
        'External or dynamic link with target="_blank" is missing rel="noopener", exposing window.opener to reverse tabnabbing.',
      remediation: REMEDIATIONS[FRONTEND_SECURITY_RULE_IDS.TARGET_BLANK_NOOPENER],
    });
  }

  // 2. window.open(url, "_blank", features) missing "noopener" / "noreferrer"
  const windowOpenRegex = /\b(?:window\.)?open\s*\(/g;
  while ((match = windowOpenRegex.exec(source)) !== null) {
    if (isCommentedOffset(source, match.index)) continue;
    // Skip unrelated method calls such as `fs.open(` or `modal.open(`
    if (match.index > 0) {
      const before = source.slice(Math.max(0, match.index - 8), match.index);
      if (before.endsWith(".") && !before.endsWith("window.")) {
        continue;
      }
    }

    const openParen = source.indexOf("(", match.index);
    const call = extractBalancedCall(source, openParen);
    if (!call || call.args.length < 2) continue;

    if (stripQuotes(call.args[1]).toLowerCase() !== "_blank") continue;
    if (RELATIVE_INTERNAL_URL_REGEX.test(call.args[0].trim())) continue;

    const featuresArg = call.args[2] ? stripQuotes(call.args[2]) : "";
    if (/\b(?:noopener|noreferrer)\b/i.test(featuresArg)) continue;

    const lineStart = lineNumberAtOffset(lineStarts, match.index);
    const lineEnd = lineNumberAtOffset(lineStarts, call.endIndex);
    findings.push({
      ruleId: FRONTEND_SECURITY_RULE_IDS.TARGET_BLANK_NOOPENER,
      cwe: "CWE-1022",
      severity: "MEDIUM",
      type: "Security",
      fileLocation: filename,
      lineStart,
      lineEnd,
      snippet: (lines[lineStart - 1] ?? "").trim(),
      description:
        'window.open(..., "_blank") is missing the "noopener" feature flag, exposing window.opener.',
      remediation: REMEDIATIONS[FRONTEND_SECURITY_RULE_IDS.TARGET_BLANK_NOOPENER],
    });
  }

  return findings;
}

/**
 * Scans frontend JS/TS/HTML/JSX source text for client-side storage, messaging,
 * and tabnabbing vulnerabilities (#2851).
 */
export function scanSourceForFrontendSecurity(
  source: string,
  filename: string,
): FrontendSecurityFinding[] {
  if (!source || !isFrontendCandidateFile(filename)) return [];

  const normalized = source.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  const lineStarts = buildLineStarts(normalized);

  return [
    ...detectWebStorageTokenWrites(normalized, filename, lines, lineStarts),
    ...detectPostMessageWildcardOrigin(normalized, filename, lines, lineStarts),
    ...detectMessageHandlersWithoutOriginCheck(normalized, filename, lines, lineStarts),
    ...detectTargetBlankMissingNoopener(normalized, filename, lines, lineStarts),
  ];
}

function extractAddedSourceForPatch(patch: string): {
  source: string;
  lineNumberMap: number[];
} {
  if (!patch) return { source: "", lineNumberMap: [] };

  if (patch.includes("@@")) {
    const parsed = parseUnifiedPatch(patch);
    const added = addedLines(parsed);
    return {
      source: added.map((l) => l.content).join("\n"),
      lineNumberMap: added.map((l) => l.number),
    };
  }

  const rawLines = patch.replace(/\r\n/g, "\n").split("\n");
  const hasDiffMarkers = rawLines.some(
    (l) =>
      (l.startsWith("+") && !l.startsWith("+++")) || (l.startsWith("-") && !l.startsWith("---")),
  );

  if (hasDiffMarkers) {
    const added: string[] = [];
    const numbers: number[] = [];
    let currentLine = 1;
    for (const line of rawLines) {
      if (line.startsWith("+++") || line.startsWith("---")) continue;
      if (line.startsWith("+")) {
        added.push(line.slice(1));
        numbers.push(currentLine);
        currentLine++;
      } else if (!line.startsWith("-")) {
        currentLine++;
      }
    }
    return { source: added.join("\n"), lineNumberMap: numbers };
  }

  return {
    source: rawLines.join("\n"),
    lineNumberMap: rawLines.map((_, idx) => idx + 1),
  };
}

/**
 * Scans a single changed file (added lines only when `patch` is a diff)
 * and converts frontend findings into `ScanFinding[]`.
 */
export function scanFileWithFrontendSecurityRules(
  file: FileChange,
  options: FrontendSecurityRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];
  if (!file.patch && !file.content) return [];
  if (!isFrontendCandidateFile(file.filename)) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  const extracted = file.patch
    ? extractAddedSourceForPatch(file.patch)
    : {
        source: (file.content ?? "").replace(/\r\n/g, "\n"),
        lineNumberMap: (file.content ?? "")
          .replace(/\r\n/g, "\n")
          .split("\n")
          .map((_, i) => i + 1),
      };

  if (!extracted.source.trim()) return [];

  const rawFindings = scanSourceForFrontendSecurity(extracted.source, file.filename);
  const repositoryId = options.repositoryId ?? "default-repo";

  return rawFindings
    .filter((finding) => !disabledSet.has(finding.ruleId))
    .map((finding) => {
      const mappedStart = extracted.lineNumberMap[finding.lineStart - 1] ?? finding.lineStart;
      const mappedEnd = extracted.lineNumberMap[finding.lineEnd - 1] ?? finding.lineEnd;
      const standardFp = computeFingerprint(
        repositoryId,
        file.filename,
        finding.type,
        finding.snippet,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        finding.type,
        finding.snippet,
      );

      return {
        type: finding.type,
        severity: finding.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic frontend security rule: ${finding.ruleId}`,
        description: `[${finding.ruleId}] (${finding.cwe}) ${finding.description}`,
        fileLocation: file.filename,
        lineStart: mappedStart,
        lineEnd: mappedEnd,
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
 * Runs deterministic frontend security rules across all changed files (#2851).
 */
export function runFrontendSecurityRules(
  files: readonly FileChange[],
  options: FrontendSecurityRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("frontend") ||
    disabledSet.has("frontend-security") ||
    disabledSet.has("frontendSecurity")
  ) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithFrontendSecurityRules(file, options));
  }
  return findings;
}

/**
 * Merges frontend security rule findings into an existing finding list without
 * duplicating findings on the same file+line or fingerprint.
 */
export function mergeFrontendSecurityWithFindings(
  frontendFindings: readonly ScanFinding[],
  existingFindings: readonly ScanFinding[],
): ScanFinding[] {
  const merged = [...existingFindings];

  for (const fe of frontendFindings) {
    const existingIndex = merged.findIndex(
      (f) =>
        (f.fileLocation === fe.fileLocation && f.lineStart === fe.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === fe.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === fe.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = merged[existingIndex];
      const sameSignature = existing.matchedSignatures?.some((s) =>
        fe.matchedSignatures?.includes(s),
      );
      if (!sameSignature) {
        merged[existingIndex] = fe;
      }
    } else {
      merged.push(fe);
    }
  }

  return merged;
}
