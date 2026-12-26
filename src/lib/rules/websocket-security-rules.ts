/**
 * Deterministic WebSocket Origin & Authentication Security Rules (#3194)
 *
 * Detects Cross-Site WebSocket Hijacking (CSWSH, CWE-1385) and unauthenticated
 * WebSocket upgrade endpoints across Node.js/TypeScript and Python:
 *
 * 1. `SEC_WS_NODE_NO_ORIGIN_OR_AUTH` (`CWE-1385`):
 *    - `ws` (`WebSocketServer` / `WebSocket.Server` / `new Server` from `"ws"`):
 *      missing `verifyClient` or HTTP `upgrade` handler validating `Origin` allowlist + auth/token.
 *    - `socket.io` (`new Server` / `io(...)` from `"socket.io"`):
 *      missing/wildcard `cors.origin` (`"*"` / `true`) or missing auth middleware (`io.use(...)` / `allowRequest`).
 *    - `uWebSockets.js` (`App().ws(...)` / `SSLApp().ws(...)`):
 *      missing `upgrade` handler validating `Origin` header and token/auth before `res.upgrade(...)`.
 *
 * 2. `SEC_WS_PYTHON_NO_ORIGIN_OR_AUTH` (`CWE-1385`):
 *    - FastAPI / Starlette `@app.websocket(...)` / `@router.websocket(...)`:
 *      calling `websocket.accept()` without checking `Origin` header against an allowlist
 *      and validating a token/session/`Depends(...)` auth dependency.
 *    - Django Channels (`WebsocketConsumer`, `AsyncWebsocketConsumer`, `JsonWebsocketConsumer`, `AsyncJsonWebsocketConsumer`):
 *      calling `self.accept()` in `connect()` without validating user/session/token
 *      and origin (`OriginValidator` / `AllowedHostsOriginValidator` / `headers` `origin` check).
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { createRuleDisableFilter } from "./disable-resolver";

export const WEBSOCKET_RULE_IDS = {
  NODE_NO_ORIGIN_OR_AUTH: "SEC_WS_NODE_NO_ORIGIN_OR_AUTH",
  PYTHON_NO_ORIGIN_OR_AUTH: "SEC_WS_PYTHON_NO_ORIGIN_OR_AUTH",
} as const;

export type WebSocketRuleId = (typeof WEBSOCKET_RULE_IDS)[keyof typeof WEBSOCKET_RULE_IDS];

export interface WebSocketRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
}

type WebSocketFramework = "ws" | "socket.io" | "uWebSockets.js" | "FastAPI" | "Django Channels";

interface ExtractedSource {
  text: string;
  addedLineNumbers: Set<number> | null;
}

const JS_TS_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const PY_FILE_RE = /\.pyw?$/i;

const WS_IMPORT_RE =
  /(?:from\s+["']ws["']|require\s*\(\s*["']ws["']\s*\)|\bWebSocketServer\b|\bWebSocket\.Server\b)/;
const SOCKET_IO_IMPORT_RE =
  /(?:from\s+["']socket\.io["']|require\s*\(\s*["']socket\.io["']\s*\)|\bSocketIOServer\b)/;
const UWS_IMPORT_RE =
  /(?:from\s+["']uWebSockets\.js["']|require\s*\(\s*["']uWebSockets\.js["']\s*\)|uWS\.(?:App|SSLApp))/;

const ORIGIN_CHECK_RE =
  /\b(?:origin|ALLOWED_ORIGINS|allowedOrigins|OriginValidator|AllowedHostsOriginValidator)\b/i;
const AUTH_CHECK_RE =
  /\b(?:token|bearer|authorization|auth|jwt|session|user\.is_authenticated|is_authenticated|Depends\s*\(|handshake\.auth|cookies?|apiKey|api_key)\b/i;

function lineNumberAt(text: string, offset: number): number {
  let line = 1;
  const limit = Math.min(offset, text.length);
  for (let i = 0; i < limit; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function extractSourceAndAddedLines(file: FileChange): ExtractedSource {
  if (file.content && file.content.trim()) {
    const normalized = file.content.replace(/\r\n/g, "\n");
    return { text: normalized, addedLineNumbers: null };
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) {
    return { text: "", addedLineNumbers: null };
  }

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
    const reconstructed: string[] = [];
    for (let i = 1; i <= maxLine; i++) {
      reconstructed.push(byLine.get(i) ?? "");
    }
    return {
      text: reconstructed.join("\n"),
      addedLineNumbers: added.size > 0 ? added : null,
    };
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
  const trimmed = line.trim();
  return (
    !trimmed ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("*") ||
    trimmed.startsWith("#")
  );
}

/**
 * Extracts a balanced block starting at the first `(` or `{` at or after `startIdx`.
 */
function extractBalancedSpan(
  text: string,
  startIdx: number,
  openChar: "(" | "{",
  closeChar: ")" | "}",
  maxScan = 4000,
): { body: string; endIdx: number } {
  const firstOpen = text.indexOf(openChar, startIdx);
  if (firstOpen < 0 || firstOpen - startIdx > 250) {
    return { body: "", endIdx: startIdx };
  }

  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  const limit = Math.min(text.length, firstOpen + maxScan);

  for (let i = firstOpen; i < limit; i++) {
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
        return { body: text.slice(firstOpen + 1, i), endIdx: i };
      }
    }
  }

  return { body: text.slice(firstOpen + 1, limit), endIdx: limit };
}

function buildRemediationSnippet(framework: WebSocketFramework): string {
  switch (framework) {
    case "ws":
      return [
        "Validate both the `Origin` header against an explicit allowlist and an auth token on WebSocket upgrade:",
        "```ts",
        'const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);',
        "const wss = new WebSocketServer({",
        "  server,",
        "  verifyClient: ({ origin, req }, done) => {",
        "    if (!origin || !ALLOWED_ORIGINS.has(origin)) return done(false, 403, 'Forbidden origin');",
        "    const token = new URL(req.url ?? '', 'https://localhost').searchParams.get('token') ?? req.headers.authorization;",
        "    return done(Boolean(token && verifyToken(token)), 401, 'Unauthorized');",
        "  },",
        "});",
        "```",
      ].join("\n");
    case "socket.io":
      return [
        "Restrict `cors.origin` to an explicit origin allowlist and enforce token/session authentication via `io.use(...)`:",
        "```ts",
        "const io = new Server(httpServer, {",
        '  cors: { origin: ["https://app.example.com"], credentials: true },',
        "});",
        "io.use((socket, next) => {",
        "  const origin = socket.handshake.headers.origin;",
        '  if (!origin || !["https://app.example.com"].includes(origin)) return next(new Error("Forbidden origin"));',
        "  const token = socket.handshake.auth?.token;",
        '  if (!token || !verifyToken(token)) return next(new Error("Unauthorized"));',
        "  return next();",
        "});",
        "```",
      ].join("\n");
    case "uWebSockets.js":
      return [
        "Implement an `upgrade` handler in `.ws(...)` to validate the `Origin` header and connect token before calling `res.upgrade(...)`:",
        "```ts",
        "App().ws('/*', {",
        "  upgrade: (res, req, context) => {",
        "    const origin = req.getHeader('origin');",
        "    const token = new URLSearchParams(req.getQuery()).get('token');",
        "    if (!ALLOWED_ORIGINS.has(origin) || !verifyToken(token)) {",
        "      res.writeStatus('403 Forbidden').end();",
        "      return;",
        "    }",
        "    res.upgrade({ userId: decodeUser(token) }, req.getHeader('sec-websocket-key'), req.getHeader('sec-websocket-protocol'), req.getHeader('sec-websocket-extensions'), context);",
        "  },",
        "});",
        "```",
      ].join("\n");
    case "FastAPI":
      return [
        "Validate the `Origin` header and authenticate a token/session before calling `await websocket.accept()`:",
        "```python",
        "@app.websocket('/ws')",
        "async def ws_endpoint(websocket: WebSocket, token: str = Query(...)):",
        '    origin = websocket.headers.get("origin")',
        "    if origin not in ALLOWED_ORIGINS or not verify_token(token):",
        "        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)",
        "        return",
        "    await websocket.accept()",
        "```",
      ].join("\n");
    case "Django Channels":
      return [
        "Wrap routing with `AllowedHostsOriginValidator(AuthMiddlewareStack(...))` AND verify `Origin` / authenticated user or token before `accept()`:",
        "```python",
        "class ChatConsumer(AsyncWebsocketConsumer):",
        "    async def connect(self):",
        '        origin = dict(self.scope.get("headers", [])).get(b"origin", b"").decode()',
        "        user = self.scope.get('user')",
        "        if origin not in ALLOWED_ORIGINS or not user or not user.is_authenticated:",
        "            await self.close(code=4003)",
        "            return",
        "        await self.accept()",
        "```",
      ].join("\n");
  }
}

function makeWsFinding(params: {
  ruleId: WebSocketRuleId;
  framework: WebSocketFramework;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  codeSnippet: string;
  summary: string;
  sigToken: string;
  repositoryId: string;
}): ScanFinding {
  const remediation = buildRemediationSnippet(params.framework);
  const sigInput = `${params.ruleId}:${params.framework}:${params.fileLocation}:${params.sigToken}`;

  return {
    type: "Vulnerability",
    category: "websocket-security",
    severity: "HIGH",
    confidence: "HIGH",
    confidenceReason: `Deterministic WebSocket CSWSH rule (${params.framework})`,
    fileLocation: params.fileLocation,
    lineStart: params.lineStart,
    lineEnd: params.lineEnd,
    codeSnippet: params.codeSnippet,
    description: `[${params.ruleId}] (CWE-1385) ${params.summary}\n\n${remediation}`,
    remediation,
    guidance: remediation,
    cwe: "CWE-1385",
    matchedSignatures: [params.ruleId],
    complianceTags: ["CSWSH", "CWE-1385"],
    fingerprint: computeFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Vulnerability",
      sigInput,
    ),
    dynamicFingerprint: computeDynamicFingerprint(
      params.repositoryId,
      params.fileLocation,
      "Vulnerability",
      sigInput,
    ).fingerprint,
  };
}

function isRangeAdded(
  lineStart: number,
  lineEnd: number,
  addedLineNumbers: Set<number> | null,
): boolean {
  if (!addedLineNumbers) return true;
  for (let ln = lineStart; ln <= lineEnd; ln++) {
    if (addedLineNumbers.has(ln)) return true;
  }
  return false;
}

function hasOriginAndAuthValidation(
  block: string,
  globalFallbackText: string,
): {
  hasOrigin: boolean;
  hasAuth: boolean;
} {
  // Wildcard / true cors.origin is insecure even when `cors` keyword is present.
  const hasWildcardOrigin = /\borigin\s*:\s*(?:["']\*["']|true)\b/.test(block);
  const hasOrigin =
    !hasWildcardOrigin &&
    (ORIGIN_CHECK_RE.test(block) ||
      /\ballowRequest\b/.test(block) ||
      (ORIGIN_CHECK_RE.test(globalFallbackText) && /\bupgrade\b/i.test(globalFallbackText)));
  const hasAuth =
    AUTH_CHECK_RE.test(block) ||
    /\b(?:io|wss)\.use\s*\(/.test(globalFallbackText) ||
    /\bverifyClient\b/.test(block);

  return { hasOrigin, hasAuth };
}

function inspectNodeWebSocketFile(
  filename: string,
  text: string,
  addedLineNumbers: Set<number> | null,
  repositoryId: string,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const lines = text.split("\n");

  const hasWsHint = WS_IMPORT_RE.test(text);
  const hasSocketIoHint = SOCKET_IO_IMPORT_RE.test(text);
  const hasUwsHint = UWS_IMPORT_RE.test(text);

  if (!hasWsHint && !hasSocketIoHint && !hasUwsHint) {
    return findings;
  }

  // File-level upgrade / middleware context helpers
  const hasFileUpgradeOriginAndAuth =
    /\.on\(\s*["']upgrade["']/.test(text) && ORIGIN_CHECK_RE.test(text) && AUTH_CHECK_RE.test(text);

  // Check `io.use(...)` blocks for auth checks across file
  let hasSocketIoAuthMiddleware = false;
  const ioUseRegex = /\bio\.use\s*\(/g;
  let ioUseMatch: RegExpExecArray | null;
  while ((ioUseMatch = ioUseRegex.exec(text)) !== null) {
    const span = extractBalancedSpan(text, ioUseMatch.index, "(", ")");
    if (AUTH_CHECK_RE.test(span.body)) {
      hasSocketIoAuthMiddleware = true;
      break;
    }
  }

  // 1. `ws`: new WebSocketServer(...) / new WebSocket.Server(...) / new Server(...) when imported from 'ws'
  if (hasWsHint) {
    const wsCtorRegex = /\bnew\s+(?:WebSocketServer|WebSocket\.Server|Server)\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = wsCtorRegex.exec(text)) !== null) {
      const startLine = lineNumberAt(text, m.index);
      if (isLineComment(lines[startLine - 1] ?? "")) continue;
      if (hasSocketIoHint && /\bnew\s+Server\s*\(/.test(m[0])) continue;

      const span = extractBalancedSpan(text, m.index, "(", ")");
      const endLine = lineNumberAt(text, span.endIdx);
      if (!isRangeAdded(startLine, endLine, addedLineNumbers)) continue;

      const body = span.body;
      const usesNoServerWithSecureUpgrade =
        /\bnoServer\s*:\s*true\b/.test(body) && hasFileUpgradeOriginAndAuth;
      if (usesNoServerWithSecureUpgrade) continue;

      const verifyMatch = /\bverifyClient\b\s*:\s*([^,\n}]+(?:\{[\s\S]*?\})?)/.exec(body);
      const hasTrivialVerify = Boolean(
        verifyMatch && /=>\s*true\s*$/.test(verifyMatch[1]?.trim() ?? ""),
      );

      let verifyOriginOk = false;
      let verifyAuthOk = false;
      if (verifyMatch && !hasTrivialVerify) {
        const verifyIdx = body.indexOf("verifyClient");
        const verifyTail = body.slice(verifyIdx);
        verifyOriginOk = ORIGIN_CHECK_RE.test(verifyTail) || ORIGIN_CHECK_RE.test(body);
        verifyAuthOk = AUTH_CHECK_RE.test(verifyTail) || AUTH_CHECK_RE.test(text);
      } else if (hasFileUpgradeOriginAndAuth) {
        verifyOriginOk = true;
        verifyAuthOk = true;
      }

      if (!verifyOriginOk || !verifyAuthOk) {
        const snippet = (lines[startLine - 1] ?? m[0]).trim();
        findings.push(
          makeWsFinding({
            ruleId: WEBSOCKET_RULE_IDS.NODE_NO_ORIGIN_OR_AUTH,
            framework: "ws",
            fileLocation: filename,
            lineStart: startLine,
            lineEnd: endLine,
            codeSnippet: snippet,
            summary: `\`ws\` server in \`${filename}\` accepts WebSocket connections without validating both an \`Origin\` allowlist and upgrade authentication (\`verifyClient\` or HTTP \`upgrade\` handler).`,
            sigToken: `ws:${startLine}`,
            repositoryId,
          }),
        );
      }
    }
  }

  // 2. `socket.io`: new Server(...) / io(...) / SocketIOServer(...)
  if (hasSocketIoHint) {
    const sioCtorRegex =
      /(?:new\s+(?:Server|SocketIOServer)|(?:\brequire\s*\(\s*["']socket\.io["']\s*\)\s*))(?:\s*\()/g;
    let m: RegExpExecArray | null;
    while ((m = sioCtorRegex.exec(text)) !== null) {
      const startLine = lineNumberAt(text, m.index);
      if (isLineComment(lines[startLine - 1] ?? "")) continue;

      const span = extractBalancedSpan(text, m.index, "(", ")");
      const endLine = lineNumberAt(text, span.endIdx);
      if (!isRangeAdded(startLine, endLine, addedLineNumbers)) continue;

      const body = span.body;
      const hasWildcardCors = /\borigin\s*:\s*(?:["']\*["']|true)\b/.test(body);
      const hasRestrictedCors = !hasWildcardCors && /\bcors\s*:\s*\{[\s\S]*\borigin\b/.test(body);
      const hasAllowRequestOrigin = /\ballowRequest\b/.test(body) && ORIGIN_CHECK_RE.test(body);
      const originOk = hasRestrictedCors || hasAllowRequestOrigin;

      const authOk =
        hasSocketIoAuthMiddleware || (/\ballowRequest\b/.test(body) && AUTH_CHECK_RE.test(body));

      if (!originOk || !authOk) {
        const snippet = (lines[startLine - 1] ?? m[0]).trim();
        const reason =
          !originOk && !authOk
            ? "missing restricted `cors.origin` allowlist and authentication middleware (`io.use` / `allowRequest`)"
            : !originOk
              ? "missing or wildcard `cors.origin` restriction"
              : "missing authentication middleware (`io.use` / `allowRequest`)";
        findings.push(
          makeWsFinding({
            ruleId: WEBSOCKET_RULE_IDS.NODE_NO_ORIGIN_OR_AUTH,
            framework: "socket.io",
            fileLocation: filename,
            lineStart: startLine,
            lineEnd: endLine,
            codeSnippet: snippet,
            summary: `\`socket.io\` server in \`${filename}\` is configured with ${reason}.`,
            sigToken: `socketio:${startLine}`,
            repositoryId,
          }),
        );
      }
    }
  }

  // 3. `uWebSockets.js`: .ws("pattern", { ... })
  if (hasUwsHint) {
    const uwsWsRegex = /\.ws\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = uwsWsRegex.exec(text)) !== null) {
      const startLine = lineNumberAt(text, m.index);
      if (isLineComment(lines[startLine - 1] ?? "")) continue;

      const span = extractBalancedSpan(text, m.index, "(", ")");
      const endLine = lineNumberAt(text, span.endIdx);
      if (!isRangeAdded(startLine, endLine, addedLineNumbers)) continue;

      const body = span.body;
      const hasUpgrade = /\bupgrade\s*:/.test(body);
      const { hasOrigin, hasAuth } = hasOriginAndAuthValidation(body, "");
      if (!hasUpgrade || !hasOrigin || !hasAuth) {
        const snippet = (lines[startLine - 1] ?? m[0]).trim();
        findings.push(
          makeWsFinding({
            ruleId: WEBSOCKET_RULE_IDS.NODE_NO_ORIGIN_OR_AUTH,
            framework: "uWebSockets.js",
            fileLocation: filename,
            lineStart: startLine,
            lineEnd: endLine,
            codeSnippet: snippet,
            summary: `\`uWebSockets.js\` route in \`${filename}\` does not enforce \`Origin\` validation and token/session authentication in an \`upgrade\` handler before accepting connections.`,
            sigToken: `uws:${startLine}`,
            repositoryId,
          }),
        );
      }
    }
  }

  return findings;
}

function extractPythonIndentedBlock(
  lines: readonly string[],
  defLineIdx: number,
): {
  blockText: string;
  endLine: number;
} {
  const defLine = lines[defLineIdx] ?? "";
  const baseIndent = defLine.length - defLine.trimStart().length;
  const collected: string[] = [defLine];
  let endLine = defLineIdx + 1;

  for (let i = defLineIdx + 1; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (!trimmed) {
      collected.push(line);
      continue;
    }
    const indent = line.length - line.trimStart().length;
    if (indent <= baseIndent && !trimmed.startsWith("@")) {
      break;
    }
    collected.push(line);
    endLine = i + 1;
  }

  return { blockText: collected.join("\n"), endLine };
}

function inspectPythonWebSocketFile(
  filename: string,
  text: string,
  addedLineNumbers: Set<number> | null,
  repositoryId: string,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const lines = text.split("\n");

  const hasFastApiWs =
    /@[A-Za-z0-9_.]*\.websocket\s*\(/.test(text) || /\bwebsocket\s*:\s*WebSocket\b/.test(text);
  const hasDjangoChannelsWs =
    /\b(?:Async)?(?:Json)?WebsocketConsumer\b/.test(text) || /\bchannels\b/.test(text);

  if (!hasFastApiWs && !hasDjangoChannelsWs) {
    return findings;
  }

  const hasGlobalOriginValidator = /\b(?:AllowedHostsOriginValidator|OriginValidator)\b/.test(text);
  const hasGlobalAuthStack = /\bAuthMiddlewareStack\b/.test(text);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (isLineComment(line)) continue;

    // 1. FastAPI WebSocket routes
    if (hasFastApiWs && /^@[A-Za-z0-9_.]*\.websocket\s*\(/.test(trimmed)) {
      let defIdx = i + 1;
      while (defIdx < lines.length && lines[defIdx]!.trim().startsWith("@")) {
        defIdx++;
      }
      if (defIdx >= lines.length || !/^\s*(?:async\s+)?def\s+/.test(lines[defIdx]!)) {
        continue;
      }

      const startLine = i + 1;
      const { blockText, endLine } = extractPythonIndentedBlock(lines, defIdx);
      if (!isRangeAdded(startLine, endLine, addedLineNumbers)) continue;

      const acceptIdx = blockText.search(/\baccept\s*\(/);
      if (acceptIdx < 0) continue;

      // Inspect everything BEFORE `.accept(...)` (signature + pre-accept validation)
      const beforeAccept = blockText.slice(0, acceptIdx);
      const hasOriginCheck = ORIGIN_CHECK_RE.test(beforeAccept);
      const hasAuthCheck = AUTH_CHECK_RE.test(beforeAccept);

      if (!hasOriginCheck || !hasAuthCheck) {
        const acceptOffsetInBlock = beforeAccept.split("\n").length - 1;
        const acceptLine = defIdx + 1 + acceptOffsetInBlock;
        const snippet = (lines[acceptLine - 1] ?? trimmed).trim();
        findings.push(
          makeWsFinding({
            ruleId: WEBSOCKET_RULE_IDS.PYTHON_NO_ORIGIN_OR_AUTH,
            framework: "FastAPI",
            fileLocation: filename,
            lineStart: acceptLine,
            lineEnd: acceptLine,
            codeSnippet: snippet,
            summary: `FastAPI WebSocket route in \`${filename}\` calls \`accept()\` without validating both an \`Origin\` allowlist and session/token authentication beforehand.`,
            sigToken: `fastapi:${acceptLine}`,
            repositoryId,
          }),
        );
      }
      continue;
    }

    // 2. Django Channels WebSocket consumers: `def connect(self):` / `async def connect(self):`
    if (hasDjangoChannelsWs && /^\s*(?:async\s+)?def\s+connect\s*\(\s*self/.test(line)) {
      const startLine = i + 1;
      const { blockText, endLine } = extractPythonIndentedBlock(lines, i);
      if (!isRangeAdded(startLine, endLine, addedLineNumbers)) continue;

      const acceptMatch = /\b(?:await\s+)?self\.accept\s*\(/.exec(blockText);
      if (!acceptMatch) continue;

      const beforeAccept = blockText.slice(0, acceptMatch.index);
      const hasOriginCheck = ORIGIN_CHECK_RE.test(beforeAccept) || hasGlobalOriginValidator;
      const hasAuthCheck = AUTH_CHECK_RE.test(beforeAccept) || hasGlobalAuthStack;

      if (!hasOriginCheck || !hasAuthCheck) {
        const acceptOffset = beforeAccept.split("\n").length - 1;
        const acceptLine = startLine + acceptOffset;
        const snippet = (lines[acceptLine - 1] ?? trimmed).trim();
        findings.push(
          makeWsFinding({
            ruleId: WEBSOCKET_RULE_IDS.PYTHON_NO_ORIGIN_OR_AUTH,
            framework: "Django Channels",
            fileLocation: filename,
            lineStart: acceptLine,
            lineEnd: acceptLine,
            codeSnippet: snippet,
            summary: `Django Channels WebSocket consumer in \`${filename}\` calls \`accept()\` without verifying both \`Origin\` (or \`AllowedHostsOriginValidator\`) and an authenticated session/token.`,
            sigToken: `channels:${acceptLine}`,
            repositoryId,
          }),
        );
      }
    }
  }

  return findings;
}

/**
 * Evaluates changed JS/TS and Python files for cross-site WebSocket hijacking
 * and unauthenticated upgrade acceptance (#3194).
 */
export function runWebSocketSecurityRules(
  fileChanges: readonly FileChange[],
  options: WebSocketRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "websocket",
  );

  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const findings: ScanFinding[] = [];

  for (const file of fileChanges) {
    const isJsTs = JS_TS_FILE_RE.test(file.filename);
    const isPy = PY_FILE_RE.test(file.filename);
    if (!isJsTs && !isPy) continue;

    const { text, addedLineNumbers } = extractSourceAndAddedLines(file);
    if (!text.trim()) continue;

    if (isJsTs && !filter.isRuleDisabled(WEBSOCKET_RULE_IDS.NODE_NO_ORIGIN_OR_AUTH)) {
      findings.push(
        ...inspectNodeWebSocketFile(file.filename, text, addedLineNumbers, repositoryId),
      );
    }

    if (isPy && !filter.isRuleDisabled(WEBSOCKET_RULE_IDS.PYTHON_NO_ORIGIN_OR_AUTH)) {
      findings.push(
        ...inspectPythonWebSocketFile(file.filename, text, addedLineNumbers, repositoryId),
      );
    }
  }

  return findings;
}
