/**
 * Deterministic Unauthenticated Mutating Route Rules (#3192)
 *
 * Detects newly added state-changing HTTP routes (POST, PUT, PATCH, DELETE)
 * across Express, Fastify, Next.js Route Handlers, Flask, and FastAPI that
 * lack recognizable authentication middleware, decorators, dependencies, or
 * explicit public-route allowlist comments (`CWE-862`, `MEDIUM`).
 *
 * Custom auth helper names can be configured in `.secureflow.json` via
 * `rules.missingAuthRoute.authHelpers` (or `authHelpers`).
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { createRuleDisableFilter } from "./disable-resolver";

export const MISSING_AUTH_ROUTE_RULE_IDS = {
  NODE_UNAUTHENTICATED_ROUTE: "SEC_ROUTE_MISSING_AUTH_NODE",
  PYTHON_UNAUTHENTICATED_ROUTE: "SEC_ROUTE_MISSING_AUTH_PYTHON",
} as const;

export type MissingAuthRouteRuleId =
  (typeof MISSING_AUTH_ROUTE_RULE_IDS)[keyof typeof MISSING_AUTH_ROUTE_RULE_IDS];

export interface MissingAuthRouteRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  /** Additional project-specific auth helper / middleware / dependency identifiers from `.secureflow.json`. */
  authHelpers?: readonly string[];
}

export const DEFAULT_ROUTE_AUTH_HELPERS: readonly string[] = [
  "requireAuth",
  "authenticate",
  "authenticateToken",
  "verifyToken",
  "verifyJwt",
  "isAuthenticated",
  "ensureAuthenticated",
  "requireUser",
  "requireSession",
  "requireAdmin",
  "requireRole",
  "authMiddleware",
  "withAuth",
  "protect",
  "getServerSession",
  "getSession",
  "currentUser",
  "checkAuth",
  "validateSession",
  "authorize",
  "passport.authenticate",
  "expressjwt",
  "jwtVerify",
  "login_required",
  "auth_required",
  "jwt_required",
  "token_required",
  "permission_required",
  "requires_auth",
  "authenticated",
  "get_current_user",
  "verify_token",
  "require_auth",
  "Depends",
  "Security",
];

type RouteFramework = "Express" | "Fastify" | "Next.js" | "Flask" | "FastAPI";

interface ExtractedSource {
  text: string;
  addedLineNumbers: Set<number> | null;
}

const JS_TS_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const PY_FILE_RE = /\.pyw?$/i;

const HTTP_CLIENT_OBJECT_RE =
  /^(?:axios|got|superagent|fetch|client|httpClient|apiClient|request|agent|cy)$/i;

const PUBLIC_ALLOWLIST_COMMENT_RE =
  /(?:@public\b|public[-_\s]route\b|auth[-_\s]?exempt\b|allow[-_\s]?unauthenticated\b|secureflow[-_\s]?(?:allow|ignore|public))/i;

const MUTATING_METHOD_RE = /^(?:post|put|patch|delete)$/i;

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

function extractSourceAndAddedLines(file: FileChange): ExtractedSource {
  if (file.content && file.content.trim()) {
    return { text: file.content.replace(/\r\n/g, "\n"), addedLineNumbers: null };
  }
  const patch = file.patch ?? "";
  if (!patch.trim()) return { text: "", addedLineNumbers: null };

  if (patch.includes("@@")) {
    const parsed = parseUnifiedPatch(patch);
    const added = new Set<number>();
    const byLine = new Map<number, string>();
    let maxLine = 0;
    for (const line of parsed.lines) {
      byLine.set(line.number, line.content);
      if (line.number > maxLine) maxLine = line.number;
      if (line.kind === "added") {
        added.add(line.number);
      }
    }
    const lines: string[] = [];
    for (let i = 1; i <= maxLine; i++) {
      lines.push(byLine.get(i) ?? "");
    }
    return { text: lines.join("\n"), addedLineNumbers: added.size > 0 ? added : null };
  }

  const rawLines = patch.replace(/\r\n/g, "\n").split("\n");
  const hasDiffMarkers = rawLines.some(
    (l) =>
      (l.startsWith("+") && !l.startsWith("+++")) || (l.startsWith("-") && !l.startsWith("---")),
  );
  if (hasDiffMarkers) {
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

  return { text: patch.replace(/\r\n/g, "\n"), addedLineNumbers: null };
}

function isLineComment(line: string): boolean {
  const t = line.trim();
  return !t || t.startsWith("//") || t.startsWith("/*") || t.startsWith("*") || t.startsWith("#");
}

function hasPublicAllowlistComment(lines: readonly string[], targetLineIdx: number): boolean {
  const start = Math.max(0, targetLineIdx - 3);
  for (let i = start; i <= targetLineIdx; i++) {
    const line = lines[i] ?? "";
    if (PUBLIC_ALLOWLIST_COMMENT_RE.test(line)) {
      return true;
    }
  }
  return false;
}

function extractBalancedSpan(
  text: string,
  searchStart: number,
  openChar: "(" | "{",
  closeChar: ")" | "}",
  maxScan = 4000,
): { body: string; endIdx: number } {
  const openIdx = text.indexOf(openChar, searchStart);
  if (openIdx < 0 || openIdx - searchStart > 160) {
    return { body: "", endIdx: searchStart };
  }

  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  const maxEnd = Math.min(text.length, openIdx + maxScan);

  for (let i = openIdx; i < maxEnd; i++) {
    const ch = text[i]!;
    const prev = i > 0 ? text[i - 1] : "";
    if (prev !== "\\") {
      if (ch === "'" && !inDouble && !inTemplate) inSingle = !inSingle;
      else if (ch === '"' && !inSingle && !inTemplate) inDouble = !inDouble;
      else if (ch === "`" && !inSingle && !inDouble) inTemplate = !inTemplate;
    }
    if (inSingle || inDouble || inTemplate) continue;
    if (ch === openChar) depth++;
    else if (ch === closeChar) {
      depth--;
      if (depth === 0) {
        return { body: text.slice(openIdx + 1, i), endIdx: i };
      }
    }
  }

  return { body: text.slice(openIdx + 1, maxEnd), endIdx: maxEnd };
}

function buildAuthHelperMatcher(customHelpers: readonly string[] = []): RegExp {
  const merged = new Set<string>(DEFAULT_ROUTE_AUTH_HELPERS);
  for (const item of customHelpers) {
    const clean = item.trim();
    if (clean) merged.add(clean);
  }
  const alts = Array.from(merged).map(escapeRegExp).join("|");
  return new RegExp(`(?:^|[^A-Za-z0-9_])(?:${alts}|auth\\s*\\()`, "m");
}

function isRangeAdded(lineStart: number, lineEnd: number, added: Set<number> | null): boolean {
  if (!added) return true;
  for (let ln = lineStart; ln <= lineEnd; ln++) {
    if (added.has(ln)) return true;
  }
  return false;
}

function deriveNextjsRoutePath(filename: string): string {
  const norm = filename.replace(/\\/g, "/");
  const appMatch = /(?:^|\/)(?:src\/)?app(\/.*?)\/route\.[cm]?[jt]sx?$/i.exec(norm);
  if (appMatch) {
    return appMatch[1] || "/";
  }
  const pagesMatch = /(?:^|\/)(?:src\/)?pages(\/api\/.*?)\.[cm]?[jt]sx?$/i.exec(norm);
  if (pagesMatch?.[1]) {
    return pagesMatch[1].replace(/\/index$/i, "") || "/api";
  }
  return norm;
}

function buildRouteRemediation(
  framework: RouteFramework,
  method: string,
  routePath: string,
): string {
  if (framework === "FastAPI") {
    return [
      `Add authentication to ${method} \`${routePath}\` (for example \`Depends(get_current_user)\`), or mark an intentional public endpoint with \`# @public\`:`,
      "```python",
      `async def endpoint(current_user: User = Depends(get_current_user)):`,
      "    ...",
      "```",
    ].join("\n");
  }
  if (framework === "Flask") {
    return [
      `Protect ${method} \`${routePath}\` with an authentication decorator such as \`@login_required\` or a token check, or document intentional public endpoints with \`# @public\`:`,
      "```python",
      "@login_required",
      "def update_resource():",
      "    ...",
      "```",
    ].join("\n");
  }
  if (framework === "Next.js") {
    return [
      `Verify session/auth at the top of ${method} \`${routePath}\` (e.g., \`getServerSession()\`, \`auth()\`, or \`requireAuth(req)\`), or annotate with \`// @public\` if intentionally public:`,
      "```ts",
      `export async function ${method}(req: NextRequest) {`,
      "  const session = await getServerSession(authOptions);",
      "  if (!session) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });",
      "  ...",
      "}",
      "```",
    ].join("\n");
  }
  return [
    `Attach authentication middleware (e.g. \`requireAuth\` or \`preHandler\`) to ${method} \`${routePath}\`, or add \`// @public\` if the endpoint is intentionally unauthenticated:`,
    "```ts",
    `router.${method.toLowerCase()}("${routePath}", requireAuth, async (req, res) => {`,
    "  ...",
    "});",
    "```",
  ].join("\n");
}

function makeMissingAuthFinding(params: {
  ruleId: MissingAuthRouteRuleId;
  framework: RouteFramework;
  method: string;
  routePath: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  codeSnippet: string;
  repositoryId: string;
}): ScanFinding {
  const remediation = buildRouteRemediation(params.framework, params.method, params.routePath);
  const sigInput = `${params.ruleId}:${params.method}:${params.routePath}`;

  return {
    type: "Missing Authentication",
    category: "access-control",
    severity: "MEDIUM",
    confidence: "HIGH",
    confidenceReason: `Deterministic unauthenticated mutating route rule (${params.framework}: ${params.method} ${params.routePath})`,
    fileLocation: params.fileLocation,
    lineStart: params.lineStart,
    lineEnd: params.lineEnd,
    codeSnippet: params.codeSnippet,
    description: `[${params.ruleId}] (CWE-862) ${params.framework} mutating route \`${params.method} ${params.routePath}\` in \`${params.fileLocation}\` has no recognizable authentication middleware, decorator, or dependency check.\n\n${remediation}`,
    remediation,
    guidance: remediation,
    cwe: "CWE-862",
    matchedSignatures: [params.ruleId],
    complianceTags: ["CWE-862", "BROKEN_ACCESS_CONTROL"],
    fingerprint: computeFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Missing Authentication",
      sigInput,
    ),
    dynamicFingerprint: computeDynamicFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Missing Authentication",
      sigInput,
    ).fingerprint,
  };
}

function inspectNodeRoutes(
  filename: string,
  text: string,
  addedLineNumbers: Set<number> | null,
  authMatcher: RegExp,
  repositoryId: string,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const lines = text.split("\n");
  const seenKeys = new Set<string>();

  // Detect file/router-wide auth guards applied before/on the router or Fastify hooks
  const protectedRouters = new Set<string>();
  const routerUseRegex = /\b([A-Za-z_][A-Za-z0-9_]*)\.use\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = routerUseRegex.exec(text)) !== null) {
    const objName = m[1]!;
    const span = extractBalancedSpan(text, m.index, "(", ")");
    if (authMatcher.test(span.body)) {
      protectedRouters.add(objName);
    }
  }

  const fastifyHookRegex =
    /\b([A-Za-z_][A-Za-z0-9_]*)\.addHook\s*\(\s*["'](?:onRequest|preHandler)["']/g;
  while ((m = fastifyHookRegex.exec(text)) !== null) {
    const objName = m[1]!;
    const span = extractBalancedSpan(text, m.index, "(", ")");
    if (authMatcher.test(span.body)) {
      protectedRouters.add(objName);
    }
  }

  // 1. Express & Fastify shorthand methods: app.post("/path", ...), router.delete("/path", ...), fastify.put("/path", ...)
  const nodeRouteRegex =
    /\b([A-Za-z_][A-Za-z0-9_]*)\.(post|put|patch|delete)\s*\(\s*(["'`])([^"'`]+)\3/gi;
  while ((m = nodeRouteRegex.exec(text)) !== null) {
    const targetObj = m[1]!;
    const method = m[2]!.toUpperCase();
    const routePath = m[4]!;
    if (HTTP_CLIENT_OBJECT_RE.test(targetObj)) continue;

    const lineIdx = lineNumberAt(text, m.index) - 1;
    if (isLineComment(lines[lineIdx] ?? "")) continue;
    if (hasPublicAllowlistComment(lines, lineIdx)) continue;
    if (protectedRouters.has(targetObj)) continue;

    const callSpan = extractBalancedSpan(text, m.index, "(", ")");
    const endLine = lineNumberAt(text, callSpan.endIdx);
    const startLine = lineIdx + 1;
    if (!isRangeAdded(startLine, endLine, addedLineNumbers)) continue;

    // Must look like a route registration (callback or middleware identifier after path)
    if (!callSpan.body.includes(",")) continue;
    if (authMatcher.test(callSpan.body)) continue;

    const framework: RouteFramework =
      /fastify/i.test(targetObj) || /\breply\b/.test(callSpan.body) ? "Fastify" : "Express";
    const key = `${method}:${routePath}:${startLine}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);

    findings.push(
      makeMissingAuthFinding({
        ruleId: MISSING_AUTH_ROUTE_RULE_IDS.NODE_UNAUTHENTICATED_ROUTE,
        framework,
        method,
        routePath,
        fileLocation: filename,
        lineStart: startLine,
        lineEnd: endLine,
        codeSnippet: (lines[lineIdx] ?? m[0]).trim(),
        repositoryId,
      }),
    );
  }

  // 2. Fastify `.route({ method: "POST", url: "/path", ... })`
  const fastifyRouteObjRegex = /\b([A-Za-z_][A-Za-z0-9_]*)\.route\s*\(\s*\{/gi;
  while ((m = fastifyRouteObjRegex.exec(text)) !== null) {
    const targetObj = m[1]!;
    const lineIdx = lineNumberAt(text, m.index) - 1;
    if (isLineComment(lines[lineIdx] ?? "")) continue;
    if (hasPublicAllowlistComment(lines, lineIdx)) continue;
    if (protectedRouters.has(targetObj)) continue;

    const objSpan = extractBalancedSpan(text, m.index, "{", "}");
    const methodMatch = /\bmethod\s*:\s*["'](POST|PUT|PATCH|DELETE)["']/i.exec(objSpan.body);
    const urlMatch = /\b(?:url|path)\s*:\s*["']([^"']+)["']/i.exec(objSpan.body);
    if (!methodMatch || !urlMatch) continue;

    const startLine = lineIdx + 1;
    const endLine = lineNumberAt(text, objSpan.endIdx);
    if (!isRangeAdded(startLine, endLine, addedLineNumbers)) continue;
    if (authMatcher.test(objSpan.body)) continue;

    const method = methodMatch[1]!.toUpperCase();
    const routePath = urlMatch[1]!;
    findings.push(
      makeMissingAuthFinding({
        ruleId: MISSING_AUTH_ROUTE_RULE_IDS.NODE_UNAUTHENTICATED_ROUTE,
        framework: "Fastify",
        method,
        routePath,
        fileLocation: filename,
        lineStart: startLine,
        lineEnd: endLine,
        codeSnippet: (lines[lineIdx] ?? m[0]).trim(),
        repositoryId,
      }),
    );
  }

  // 3. Next.js App Router Route Handlers: `export async function POST(...)` / `export const DELETE = ...`
  const isNextRouteFile = /(?:^|\/)(?:src\/)?app\/.*\/route\.[cm]?[jt]sx?$/i.test(
    filename.replace(/\\/g, "/"),
  );
  if (isNextRouteFile || /\bNextRequest\b|\bNextResponse\b/.test(text)) {
    const nextExportRegex =
      /\bexport\s+(?:async\s+)?(?:function\s+(POST|PUT|PATCH|DELETE)\b|const\s+(POST|PUT|PATCH|DELETE)\s*=)/g;
    while ((m = nextExportRegex.exec(text)) !== null) {
      const method = (m[1] ?? m[2] ?? "").toUpperCase();
      if (!MUTATING_METHOD_RE.test(method)) continue;

      const lineIdx = lineNumberAt(text, m.index) - 1;
      if (isLineComment(lines[lineIdx] ?? "")) continue;
      if (hasPublicAllowlistComment(lines, lineIdx)) continue;

      const startLine = lineIdx + 1;
      const bodySpan = extractBalancedSpan(text, m.index, "{", "}");
      const endLine = Math.max(startLine, lineNumberAt(text, bodySpan.endIdx));
      if (!isRangeAdded(startLine, endLine, addedLineNumbers)) continue;

      // Also check RHS expression if wrapped e.g. `export const POST = withAuth(...)`
      const lineTail = (lines[lineIdx] ?? "").slice(0, 220);
      if (authMatcher.test(lineTail) || authMatcher.test(bodySpan.body)) continue;

      const routePath = deriveNextjsRoutePath(filename);
      findings.push(
        makeMissingAuthFinding({
          ruleId: MISSING_AUTH_ROUTE_RULE_IDS.NODE_UNAUTHENTICATED_ROUTE,
          framework: "Next.js",
          method,
          routePath,
          fileLocation: filename,
          lineStart: startLine,
          lineEnd: endLine,
          codeSnippet: (lines[lineIdx] ?? m[0]).trim(),
          repositoryId,
        }),
      );
    }
  }

  return findings;
}

function extractPythonFunctionBlock(
  lines: readonly string[],
  defLineIdx: number,
): { text: string; endLine: number } {
  const defLine = lines[defLineIdx] ?? "";
  const baseIndent = defLine.length - defLine.trimStart().length;
  const parts: string[] = [defLine];
  let endLine = defLineIdx + 1;

  for (let i = defLineIdx + 1; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (!trimmed) {
      parts.push(line);
      continue;
    }
    const indent = line.length - line.trimStart().length;
    if (indent <= baseIndent && !trimmed.startsWith("@")) {
      break;
    }
    parts.push(line);
    endLine = i + 1;
  }

  return { text: parts.join("\n"), endLine };
}

function inspectPythonRoutes(
  filename: string,
  text: string,
  addedLineNumbers: Set<number> | null,
  authMatcher: RegExp,
  repositoryId: string,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const lines = text.split("\n");

  const isFlask = /\bFlask\b|\bBlueprint\b|\bfrom\s+flask\b/.test(text);
  const isFastApi = /\bFastAPI\b|\bAPIRouter\b|\bfrom\s+fastapi\b/.test(text);
  if (!isFlask && !isFastApi) {
    return findings;
  }

  // Router-level FastAPI dependency / Flask before_request guard
  const fileHasGlobalAuthGuard =
    /\b(?:APIRouter|FastAPI)\([^)]*\bdependencies\s*=\s*\[[^\]]*(?:Depends|Security)/.test(text) ||
    (/@[A-Za-z0-9_.]+\.before_request\b/.test(text) && authMatcher.test(text));

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (isLineComment(line)) continue;
    if (!trimmed.startsWith("@")) continue;

    // Collect full decorator block above def
    const decStartIdx = i;
    const decLines: string[] = [];
    let j = i;
    while (j < lines.length && lines[j]!.trim().startsWith("@")) {
      decLines.push(lines[j]!);
      j++;
    }
    while (j < lines.length && !lines[j]!.trim()) {
      j++;
    }
    if (j >= lines.length || !/^\s*(?:async\s+)?def\s+/.test(lines[j]!)) {
      continue;
    }

    const defIdx = j;
    i = j; // advance outer loop past decorators

    const decoratorBlock = decLines.join("\n");
    const methodRouteMatch =
      /@([A-Za-z0-9_.]+)\.(post|put|patch|delete)\s*\(\s*["']([^"']+)["']/i.exec(decoratorBlock);
    const genericRouteMatch =
      /@([A-Za-z0-9_.]+)\.route\s*\(\s*["']([^"']+)["'][^)]*\bmethods\s*=\s*\[([^\]]+)\]/i.exec(
        decoratorBlock,
      );

    let method = "";
    let routePath = "";
    let routerVar = "";

    if (methodRouteMatch) {
      routerVar = methodRouteMatch[1]!;
      method = methodRouteMatch[2]!.toUpperCase();
      routePath = methodRouteMatch[3]!;
    } else if (genericRouteMatch) {
      routerVar = genericRouteMatch[1]!;
      routePath = genericRouteMatch[2]!;
      const methodsList = genericRouteMatch[3]!;
      const foundMethod = /\b(POST|PUT|PATCH|DELETE)\b/i.exec(methodsList);
      if (!foundMethod) continue;
      method = foundMethod[1]!.toUpperCase();
    } else {
      continue;
    }

    if (hasPublicAllowlistComment(lines, decStartIdx)) continue;
    if (fileHasGlobalAuthGuard) continue;

    const { text: fnBlock, endLine } = extractPythonFunctionBlock(lines, defIdx);
    const startLine = decStartIdx + 1;
    if (!isRangeAdded(startLine, endLine, addedLineNumbers)) continue;

    const fullRouteSection = `${decoratorBlock}\n${fnBlock}`;
    if (authMatcher.test(fullRouteSection)) continue;

    const framework: RouteFramework =
      isFastApi || /\b(?:APIRouter|FastAPI)\b/.test(text) || /^router$/i.test(routerVar)
        ? "FastAPI"
        : "Flask";

    findings.push(
      makeMissingAuthFinding({
        ruleId: MISSING_AUTH_ROUTE_RULE_IDS.PYTHON_UNAUTHENTICATED_ROUTE,
        framework,
        method,
        routePath,
        fileLocation: filename,
        lineStart: startLine,
        lineEnd: endLine,
        codeSnippet: decLines[0]!.trim(),
        repositoryId,
      }),
    );
  }

  return findings;
}

/**
 * Evaluates added Express, Fastify, Next.js, Flask, and FastAPI mutating routes
 * missing authentication middleware, decorators, or dependencies (#3192).
 */
export function runMissingAuthRouteRules(
  fileChanges: readonly FileChange[],
  options: MissingAuthRouteRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "missingAuthRoute",
  );

  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const authMatcher = buildAuthHelperMatcher(options.authHelpers);
  const findings: ScanFinding[] = [];

  for (const file of fileChanges) {
    const isJsTs = JS_TS_FILE_RE.test(file.filename);
    const isPy = PY_FILE_RE.test(file.filename);
    if (!isJsTs && !isPy) continue;

    const { text, addedLineNumbers } = extractSourceAndAddedLines(file);
    if (!text.trim()) continue;

    if (isJsTs && !filter.isRuleDisabled(MISSING_AUTH_ROUTE_RULE_IDS.NODE_UNAUTHENTICATED_ROUTE)) {
      findings.push(
        ...inspectNodeRoutes(file.filename, text, addedLineNumbers, authMatcher, repositoryId),
      );
    }

    if (isPy && !filter.isRuleDisabled(MISSING_AUTH_ROUTE_RULE_IDS.PYTHON_UNAUTHENTICATED_ROUTE)) {
      findings.push(
        ...inspectPythonRoutes(file.filename, text, addedLineNumbers, authMatcher, repositoryId),
      );
    }
  }

  return findings;
}
