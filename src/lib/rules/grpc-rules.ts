/**
 * Deterministic gRPC Transport & Authentication Security Rules (#3000)
 *
 * Inspects Python (`grpc` / `grpcio` / `grpc.aio`), Go (`google.golang.org/grpc`),
 * Java (`io.grpc` / `grpc-java`), and Node.js (`@grpc/grpc-js`, `grpc`) for:
 *
 * 1. Plaintext / insecure client channels (`SEC_GRPC_PLAINTEXT_CHANNEL`, CWE-319):
 *    - Python: `grpc.insecure_channel(...)`, `grpc.aio.insecure_channel(...)`
 *    - Go: `grpc.WithInsecure()`, `insecure.NewCredentials()`, `grpc.Dial` / `grpc.NewClient` missing `WithTransportCredentials`
 *    - Java: `ManagedChannelBuilder` / `NettyChannelBuilder` `.usePlaintext()`, `InsecureChannelCredentials.create()`
 *    - Node.js: `credentials.createInsecure()`, `ChannelCredentials.createInsecure()`
 *
 * 2. gRPC servers configured without TLS credentials (`SEC_GRPC_SERVER_NO_TLS`, CWE-319):
 *    - Python: `server.add_insecure_port(...)`
 *    - Go: `grpc.NewServer(...)` without `grpc.Creds(...)`
 *    - Java: `ServerBuilder.forPort(...)` / `NettyServerBuilder.forPort(...)` without `.useTransportSecurity(...)` / `.sslContext(...)` or `Grpc.newServerBuilderForPort(..., InsecureServerCredentials.create())`
 *    - Node.js: `ServerCredentials.createInsecure()`
 *
 * 3. gRPC servers created without authentication interceptors (`SEC_GRPC_NO_AUTH_INTERCEPTOR`, CWE-306):
 *    - Python: `grpc.server(...)` / `grpc.aio.server(...)` without `interceptors=[...]`
 *    - Go: `grpc.NewServer(...)` without `UnaryInterceptor` / `ChainUnaryInterceptor` / `StreamInterceptor` / `ChainStreamInterceptor`
 *    - Java: `ServerBuilder.forPort(...)` / `Grpc.newServerBuilderForPort(...)` without `.intercept(...)`
 *    - Node.js: `new grpc.Server(...)` without an authentication interceptor or metadata authorization check
 *
 * Loopback addresses (`localhost`, `127.0.0.1`, `[::1]`, `::1`, `unix://`) are
 * downgraded to LOW severity by default or skipped when configured via
 * `loopbackBehavior: "skip"` / `skipLoopback: true`, and `allowedTargets` /
 * `allowTestFiles` permit local/test-only allowlists.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const GRPC_RULE_IDS = {
  PLAINTEXT_CHANNEL: "SEC_GRPC_PLAINTEXT_CHANNEL",
  SERVER_NO_TLS: "SEC_GRPC_SERVER_NO_TLS",
  NO_AUTH_INTERCEPTOR: "SEC_GRPC_NO_AUTH_INTERCEPTOR",
} as const;

export type GrpcRuleId = (typeof GRPC_RULE_IDS)[keyof typeof GRPC_RULE_IDS];

export type GrpcLanguage = "python" | "go" | "java" | "node";

export type GrpcLoopbackBehavior = "downgrade" | "skip";

export interface GrpcRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  /** Host/target patterns (exact or `*` wildcards) that are allowed to use plaintext (e.g., `mock-grpc:50051`, `*.test.local`). */
  allowedTargets?: readonly string[];
  /** Controls loopback (`localhost`, `127.0.0.1`, `::1`, `[::1]`, `unix://`) handling. Default: `"downgrade"` (lowers severity to `LOW`). */
  loopbackBehavior?: GrpcLoopbackBehavior;
  /** Convenience boolean alias for `loopbackBehavior: "skip"`. */
  skipLoopback?: boolean;
  /** Skip test files (`*.test.*`, `*_test.go`, `test_*.py`, `*Test.java`, `__tests__`) when true. */
  allowTestFiles?: boolean;
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

interface GrpcCandidateFinding {
  ruleId: GrpcRuleId;
  cwe: string;
  severity: Severity;
  title: string;
  lineStart: number;
  lineEnd: number;
  codeSnippet: string;
  description: string;
  remediation: string;
  target?: string | null;
  isLoopback?: boolean;
}

const PY_FILE_RE = /\.pyw?$/i;
const GO_FILE_RE = /\.go$/i;
const JAVA_FILE_RE = /\.(?:java|kts?)$/i;
const JS_TS_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;

const GRPC_IMPORT_OR_SYMBOL_HINT_RE =
  /\b(?:grpc|grpcio|insecure_channel|add_insecure_port|WithInsecure|NewServer|ManagedChannelBuilder|NettyChannelBuilder|ServerBuilder|NettyServerBuilder|ServerCredentials|ChannelCredentials|createInsecure|InsecureChannelCredentials|InsecureServerCredentials)\b/;

const LOOPBACK_TARGET_RE =
  /^(?:dns:\/\/\/)?(?:https?:\/\/)?(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|::1|0\.0\.0\.0(?=:)|unix:\/\/)(?::\d+)?(?:\/|$)/i;
const LOOPBACK_HOST_ONLY_RE = /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|::1)$/i;

const TLS_EXAMPLES: Readonly<Record<GrpcLanguage, string>> = {
  python: [
    "```python",
    "# Client (TLS):",
    "creds = grpc.ssl_channel_credentials()",
    'channel = grpc.secure_channel("api.internal:443", creds)',
    "",
    "# Server (TLS + Auth Interceptor):",
    "server_creds = grpc.ssl_server_credentials([(private_key_pem, cert_chain_pem)])",
    "server = grpc.server(futures.ThreadPoolExecutor(), interceptors=[AuthInterceptor()])",
    'server.add_secure_port("[::]:443", server_creds)',
    "```",
  ].join("\n"),
  go: [
    "```go",
    "// Client (TLS):",
    'creds, err := credentials.NewClientTLSFromFile("ca.pem", "")',
    'conn, err := grpc.NewClient("api.internal:443", grpc.WithTransportCredentials(creds))',
    "",
    "// Server (TLS + Auth Interceptor):",
    'serverCreds, err := credentials.NewServerTLSFromFile("server.crt", "server.key")',
    "s := grpc.NewServer(grpc.Creds(serverCreds), grpc.UnaryInterceptor(authUnaryInterceptor))",
    "```",
  ].join("\n"),
  java: [
    "```java",
    "// Client (TLS):",
    'ManagedChannel channel = ManagedChannelBuilder.forAddress("api.internal", 443)',
    "    .useTransportSecurity()",
    "    .build();",
    "",
    "// Server (TLS + Auth Interceptor):",
    "Server server = ServerBuilder.forPort(443)",
    "    .useTransportSecurity(certChainFile, privateKeyFile)",
    "    .intercept(new AuthServerInterceptor())",
    "    .build();",
    "```",
  ].join("\n"),
  node: [
    "```ts",
    "// Client (TLS):",
    "const client = new GreeterClient(",
    '  "api.internal:443",',
    "  grpc.credentials.createSsl(caCertBuffer),",
    ");",
    "",
    "// Server (TLS + Auth Check):",
    "server.bindAsync(",
    '  "0.0.0.0:443",',
    "  grpc.ServerCredentials.createSsl(rootCert, [{ private_key, cert_chain }], true),",
    "  callback,",
    ");",
    "```",
  ].join("\n"),
};

function detectGrpcLanguage(filename: string): GrpcLanguage | null {
  if (PY_FILE_RE.test(filename)) return "python";
  if (GO_FILE_RE.test(filename)) return "go";
  if (JAVA_FILE_RE.test(filename)) return "java";
  if (JS_TS_FILE_RE.test(filename)) return "node";
  return null;
}

export function isGrpcTestFilePath(filename: string): boolean {
  const norm = filename.replace(/\\/g, "/");
  return (
    /(?:^|\/)(?:__tests__|tests?|spec|e2e|fixtures?)\//i.test(norm) ||
    /(?:\.test|\.spec|_test|_spec)\.[a-z0-9]+$/i.test(norm) ||
    /(?:^|\/)test_[^/]+\.py$/i.test(norm) ||
    /(?:Test|Tests|Spec)\.(?:java|kt)$/i.test(norm)
  );
}

function isCommentLine(line: string, lang: GrpcLanguage): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (lang === "python") {
    return trimmed.startsWith("#");
  }
  return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
}

function extractLines(source: string): AnalyzedLine[] {
  if (!source || !source.trim()) return [];
  const isDiff =
    source.includes("@@") &&
    (source.includes("\n+") || source.startsWith("+") || source.includes("--- "));

  if (isDiff) {
    try {
      const parsed = parseUnifiedPatch(source);
      if (parsed.lines.length > 0) {
        return parsed.lines.map((l) => ({
          number: l.number,
          content: l.content,
          kind: l.kind,
        }));
      }
    } catch {
      // Fall through
    }
  }

  return source.split(/\r?\n/).map((content, idx) => ({
    number: idx + 1,
    content,
    kind: "added" as const,
  }));
}

function collectCallWindow(
  lines: readonly AnalyzedLine[],
  startIndex: number,
  maxLines = 8,
): { text: string; endIndex: number } {
  const collected: string[] = [];
  let parenDepth = 0;
  let seenOpenParen = false;
  let endIndex = startIndex;

  for (let i = startIndex; i < Math.min(lines.length, startIndex + maxLines); i++) {
    const content = lines[i]!.content;
    collected.push(content);
    endIndex = i;

    for (let c = 0; c < content.length; c++) {
      const ch = content[c]!;
      if (ch === "(") {
        parenDepth++;
        seenOpenParen = true;
      } else if (ch === ")" && parenDepth > 0) {
        parenDepth--;
      }
    }

    if (seenOpenParen && parenDepth === 0) {
      // For Java builder chains spanning lines (`.forAddress(...)\n.usePlaintext()`),
      // stop cleanly once the chain terminates with `;` or a non-chained statement.
      const trimmed = content.trim();
      const nextTrimmed = lines[i + 1]?.content.trim() ?? "";
      if (!nextTrimmed.startsWith(".") && (trimmed.endsWith(";") || !trimmed.endsWith(")"))) {
        break;
      }
      if (!nextTrimmed.startsWith(".")) {
        break;
      }
    }
  }

  return { text: collected.join("\n"), endIndex };
}

function extractStringLiterals(text: string): string[] {
  const literals: string[] = [];
  const quoteRe = /(["'`])([^"'`\r\n]{1,200})\1/g;
  let m: RegExpExecArray | null;
  while ((m = quoteRe.exec(text)) !== null) {
    literals.push(m[2]!);
  }
  return literals;
}

function extractTargetFromContext(
  windowText: string,
  prevLinesText: string,
  fileVarTargets: ReadonlyMap<string, string>,
): string | null {
  const literals = extractStringLiterals(windowText);
  for (const lit of literals) {
    if (
      LOOPBACK_TARGET_RE.test(lit) ||
      LOOPBACK_HOST_ONLY_RE.test(lit) ||
      lit.includes(":") ||
      lit.includes(".")
    ) {
      return lit;
    }
  }

  // Check if a known variable holding a target/address appears inside the call
  for (const [varName, val] of fileVarTargets.entries()) {
    const varRe = new RegExp(`\\b${varName}\\b`);
    if (varRe.test(windowText)) {
      return val;
    }
  }

  // Fallback check against immediate preceding line
  const prevLiterals = extractStringLiterals(prevLinesText);
  for (const lit of prevLiterals) {
    if (LOOPBACK_TARGET_RE.test(lit) || LOOPBACK_HOST_ONLY_RE.test(lit)) {
      return lit;
    }
  }
  return null;
}

export function isLoopbackTarget(target?: string | null): boolean {
  if (!target) return false;
  const trimmed = target.trim();
  if (!trimmed) return false;
  if (LOOPBACK_TARGET_RE.test(trimmed) || LOOPBACK_HOST_ONLY_RE.test(trimmed)) {
    return true;
  }
  // Handle host literals passed cleanly without port (e.g. forAddress("localhost", 50051))
  const lower = trimmed.toLowerCase();
  return (
    lower === "localhost" ||
    lower === "127.0.0.1" ||
    lower === "::1" ||
    lower === "[::1]" ||
    lower.startsWith("localhost:") ||
    lower.startsWith("127.0.0.1:") ||
    lower.startsWith("[::1]:") ||
    lower.startsWith("unix://")
  );
}

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function isTargetAllowlisted(
  target: string | null | undefined,
  allowedTargets: readonly string[],
): boolean {
  if (!target || allowedTargets.length === 0) return false;
  const normalized = target.trim().toLowerCase();
  const hostOnly =
    normalized.replace(/^(?:dns:\/\/\/|https?:\/\/)/, "").split(":")[0] ?? normalized;

  for (const rawPattern of allowedTargets) {
    const pattern = rawPattern.trim().toLowerCase();
    if (!pattern) continue;
    const regex = new RegExp(
      `^${pattern
        .split("*")
        .map((part) => escapeRegExp(part))
        .join("[^/]*")}$`,
    );
    if (regex.test(normalized) || regex.test(hostOnly)) {
      return true;
    }
  }
  return false;
}

function collectTargetVariableMap(lines: readonly AnalyzedLine[]): Map<string, string> {
  const vars = new Map<string, string>();
  const assignRe =
    /(?:const|let|var|val|String)?\s*([A-Za-z_]\w*)\s*:?=\s*["'`]([^"'`\r\n]{1,200})["'`]/;
  for (const line of lines) {
    const match = assignRe.exec(line.content);
    if (match) {
      vars.set(match[1]!, match[2]!);
    }
  }
  return vars;
}

function hasLoopbackServerBindInFile(lines: readonly AnalyzedLine[], fileText: string): boolean {
  for (const line of lines) {
    if (
      /(?:add_insecure_port|Listen|forPort|bindAsync|bind)\s*\(/.test(line.content) &&
      extractStringLiterals(line.content).some((lit) => isLoopbackTarget(lit))
    ) {
      return true;
    }
  }
  return /\bnet\s*\.\s*Listen\s*\([^)]*["'`](?:127\.0\.0\.1|localhost|\[::1\]):\d+["'`]/.test(
    fileText,
  );
}

function analyzePythonGrpc(
  lines: readonly AnalyzedLine[],
  fileText: string,
  varTargets: ReadonlyMap<string, string>,
): GrpcCandidateFinding[] {
  const findings: GrpcCandidateFinding[] = [];
  const hasAuthInterceptorInFile =
    /\bServerInterceptor\b/.test(fileText) ||
    /\binterceptors\s*=\s*\[[^\]]+\]/.test(fileText) ||
    /\baio\s*\.\s*ServerInterceptor\b/.test(fileText);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.kind !== "added" || isCommentLine(line.content, "python")) continue;

    // 1. Plaintext client channel: grpc.insecure_channel(...) / grpc.aio.insecure_channel(...)
    if (/\bgrpc\s*\.\s*(?:aio\s*\.\s*)?insecure_channel\s*\(/.test(line.content)) {
      const win = collectCallWindow(lines, i, 5);
      const target = extractTargetFromContext(
        win.text,
        lines[Math.max(0, i - 1)]?.content ?? "",
        varTargets,
      );
      const loopback = isLoopbackTarget(target);
      findings.push({
        ruleId: GRPC_RULE_IDS.PLAINTEXT_CHANNEL,
        cwe: "CWE-319",
        severity: loopback ? "LOW" : "HIGH",
        title: "Plaintext gRPC Client Channel (Python grpc.insecure_channel)",
        lineStart: line.number,
        lineEnd: lines[win.endIndex]!.number,
        codeSnippet: line.content.trim(),
        target,
        isLoopback: loopback,
        description: `[${GRPC_RULE_IDS.PLAINTEXT_CHANNEL}] (CWE-319) Python gRPC client creates an unencrypted plaintext channel via \`insecure_channel()\`. Plaintext gRPC exposes RPC payloads, metadata, and authentication tokens to network interception and MITM attacks.${loopback ? " (Loopback target detected; severity lowered to LOW.)" : ""}`,
        remediation: `Replace \`grpc.insecure_channel()\` with \`grpc.secure_channel()\` using \`grpc.ssl_channel_credentials()\`:\n${TLS_EXAMPLES.python}`,
      });
    }

    // 2. Python server binding insecure port: server.add_insecure_port(...)
    if (/\.\s*add_insecure_port\s*\(/.test(line.content)) {
      const win = collectCallWindow(lines, i, 4);
      const target = extractTargetFromContext(
        win.text,
        lines[Math.max(0, i - 1)]?.content ?? "",
        varTargets,
      );
      const loopback = isLoopbackTarget(target);
      findings.push({
        ruleId: GRPC_RULE_IDS.SERVER_NO_TLS,
        cwe: "CWE-319",
        severity: loopback ? "LOW" : "HIGH",
        title: "gRPC Server Listening Without TLS (Python add_insecure_port)",
        lineStart: line.number,
        lineEnd: lines[win.endIndex]!.number,
        codeSnippet: line.content.trim(),
        target,
        isLoopback: loopback,
        description: `[${GRPC_RULE_IDS.SERVER_NO_TLS}] (CWE-319) Python gRPC server binds an unencrypted port with \`add_insecure_port()\`, exposing inbound RPC traffic and credentials to eavesdropping or tampering.${loopback ? " (Loopback bind detected; severity lowered to LOW.)" : ""}`,
        remediation: `Use \`server.add_secure_port()\` with \`grpc.ssl_server_credentials()\`:\n${TLS_EXAMPLES.python}`,
      });
    }

    // 3. Python grpc.server(...) without interceptors
    if (/\bgrpc\s*\.\s*(?:aio\s*\.\s*)?server\s*\(/.test(line.content)) {
      const win = collectCallWindow(lines, i, 6);
      const hasInterceptorsArg =
        /\binterceptors\s*=/.test(win.text) && !/\binterceptors\s*=\s*\[\s*\]/.test(win.text);
      if (!hasInterceptorsArg && !hasAuthInterceptorInFile) {
        const loopback = hasLoopbackServerBindInFile(lines, fileText);
        findings.push({
          ruleId: GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR,
          cwe: "CWE-306",
          severity: loopback ? "LOW" : "MEDIUM",
          title: "gRPC Server Missing Authentication Interceptor (Python)",
          lineStart: line.number,
          lineEnd: lines[win.endIndex]!.number,
          codeSnippet: line.content.trim(),
          isLoopback: loopback,
          description: `[${GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR}] (CWE-306) Python \`grpc.server()\` is initialized without server \`interceptors\` to enforce authentication or authorization across RPC methods.`,
          remediation: `Attach a \`grpc.ServerInterceptor\` verifying caller credentials alongside TLS transport:\n${TLS_EXAMPLES.python}`,
        });
      }
    }
  }

  return findings;
}

function analyzeGoGrpc(
  lines: readonly AnalyzedLine[],
  fileText: string,
  varTargets: ReadonlyMap<string, string>,
): GrpcCandidateFinding[] {
  const findings: GrpcCandidateFinding[] = [];
  const hasServerTlsInFile =
    /\bgrpc\s*\.\s*Creds\s*\(/.test(fileText) ||
    /\bcredentials\s*\.\s*NewServerTLSFromFile\b/.test(fileText) ||
    /\bcredentials\s*\.\s*NewTLS\b/.test(fileText);
  const hasServerAuthInterceptorInFile =
    /\bgrpc\s*\.\s*(?:Chain)?(?:Unary|Stream)Interceptor\s*\(/.test(fileText);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.kind !== "added" || isCommentLine(line.content, "go")) continue;

    // 1a. Explicit insecure credentials: grpc.WithInsecure() or insecure.NewCredentials()
    if (
      /\bgrpc\s*\.\s*WithInsecure\s*\(/.test(line.content) ||
      /\binsecure\s*\.\s*NewCredentials\s*\(/.test(line.content)
    ) {
      const prevContext = lines
        .slice(Math.max(0, i - 3), i + 1)
        .map((l) => l.content)
        .join("\n");
      const target = extractTargetFromContext(line.content, prevContext, varTargets);
      const loopback = isLoopbackTarget(target);
      findings.push({
        ruleId: GRPC_RULE_IDS.PLAINTEXT_CHANNEL,
        cwe: "CWE-319",
        severity: loopback ? "LOW" : "HIGH",
        title: "Plaintext gRPC Client Channel (Go grpc.WithInsecure / insecure.NewCredentials)",
        lineStart: line.number,
        lineEnd: line.number,
        codeSnippet: line.content.trim(),
        target,
        isLoopback: loopback,
        description: `[${GRPC_RULE_IDS.PLAINTEXT_CHANNEL}] (CWE-319) Go gRPC client disables transport security using \`grpc.WithInsecure()\` or \`insecure.NewCredentials()\`, sending all RPC payloads and auth headers in cleartext.${loopback ? " (Loopback target detected; severity lowered to LOW.)" : ""}`,
        remediation: `Configure TLS credentials with \`grpc.WithTransportCredentials(...)\`:\n${TLS_EXAMPLES.go}`,
      });
    } else if (/\bgrpc\s*\.\s*(?:Dial|DialContext|NewClient)\s*\(/.test(line.content)) {
      // 1b. grpc.Dial / DialContext / NewClient omitting transport credentials option
      const win = collectCallWindow(lines, i, 6);
      const hasTlsDialOption =
        /\bWithTransportCredentials\s*\(/.test(win.text) ||
        /\bWithInsecure\s*\(/.test(win.text) ||
        /\binsecure\s*\.\s*NewCredentials\b/.test(win.text) ||
        /\bopts\s*\.\.\./.test(win.text);
      if (!hasTlsDialOption) {
        const target = extractTargetFromContext(
          win.text,
          lines[Math.max(0, i - 1)]?.content ?? "",
          varTargets,
        );
        const loopback = isLoopbackTarget(target);
        findings.push({
          ruleId: GRPC_RULE_IDS.PLAINTEXT_CHANNEL,
          cwe: "CWE-319",
          severity: loopback ? "LOW" : "HIGH",
          title: "gRPC Client Missing Transport Credentials (Go)",
          lineStart: line.number,
          lineEnd: lines[win.endIndex]!.number,
          codeSnippet: line.content.trim(),
          target,
          isLoopback: loopback,
          description: `[${GRPC_RULE_IDS.PLAINTEXT_CHANNEL}] (CWE-319) Go gRPC client dial call omits \`grpc.WithTransportCredentials(...)\`, leaving the channel unencrypted or improperly authenticated.`,
          remediation: `Pass explicit TLS transport credentials via \`grpc.WithTransportCredentials(...)\`:\n${TLS_EXAMPLES.go}`,
        });
      }
    }

    // 2 & 3. Go server: grpc.NewServer(...)
    if (/\bgrpc\s*\.\s*NewServer\s*\(/.test(line.content)) {
      const win = collectCallWindow(lines, i, 6);
      const passesOptsSlice = /\b[A-Za-z_]\w*opts?\s*\.\.\./i.test(win.text);
      const hasCreds =
        /\bgrpc\s*\.\s*Creds\s*\(/.test(win.text) || (passesOptsSlice && hasServerTlsInFile);
      const hasAuthInterceptor =
        /\bgrpc\s*\.\s*(?:Chain)?(?:Unary|Stream)Interceptor\s*\(/.test(win.text) ||
        (passesOptsSlice && hasServerAuthInterceptorInFile);
      const loopback = hasLoopbackServerBindInFile(lines, fileText);

      if (!hasCreds) {
        findings.push({
          ruleId: GRPC_RULE_IDS.SERVER_NO_TLS,
          cwe: "CWE-319",
          severity: loopback ? "LOW" : "HIGH",
          title: "gRPC Server Configured Without TLS Credentials (Go grpc.NewServer)",
          lineStart: line.number,
          lineEnd: lines[win.endIndex]!.number,
          codeSnippet: line.content.trim(),
          isLoopback: loopback,
          description: `[${GRPC_RULE_IDS.SERVER_NO_TLS}] (CWE-319) Go \`grpc.NewServer()\` is created without \`grpc.Creds(...)\`, serving plaintext gRPC traffic susceptible to sniffing and MITM attacks.`,
          remediation: `Configure TLS server credentials with \`grpc.Creds(...)\`:\n${TLS_EXAMPLES.go}`,
        });
      }

      if (!hasAuthInterceptor) {
        findings.push({
          ruleId: GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR,
          cwe: "CWE-306",
          severity: loopback ? "LOW" : "MEDIUM",
          title: "gRPC Server Missing Authentication Interceptor (Go grpc.NewServer)",
          lineStart: line.number,
          lineEnd: lines[win.endIndex]!.number,
          codeSnippet: line.content.trim(),
          isLoopback: loopback,
          description: `[${GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR}] (CWE-306) Go \`grpc.NewServer()\` has no unary or stream interceptor configured to enforce authentication/authorization on RPC handlers.`,
          remediation: `Register an authentication interceptor via \`grpc.UnaryInterceptor\` / \`grpc.ChainUnaryInterceptor\` alongside TLS:\n${TLS_EXAMPLES.go}`,
        });
      }
    }
  }

  return findings;
}

function analyzeJavaGrpc(
  lines: readonly AnalyzedLine[],
  fileText: string,
  varTargets: ReadonlyMap<string, string>,
): GrpcCandidateFinding[] {
  const findings: GrpcCandidateFinding[] = [];
  const hasServerAuthInFile =
    /\.\s*intercept\s*\(/.test(fileText) || /\bServerInterceptor\b/.test(fileText);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.kind !== "added" || isCommentLine(line.content, "java")) continue;

    // 1. Plaintext channel: .usePlaintext() or InsecureChannelCredentials.create()
    if (
      /\.\s*usePlaintext\s*\(\s*\)/.test(line.content) ||
      /\bInsecureChannelCredentials\s*\.\s*create\s*\(\s*\)/.test(line.content)
    ) {
      const prevContext = lines
        .slice(Math.max(0, i - 4), i + 1)
        .map((l) => l.content)
        .join("\n");
      const target = extractTargetFromContext(line.content, prevContext, varTargets);
      const loopback = isLoopbackTarget(target);
      findings.push({
        ruleId: GRPC_RULE_IDS.PLAINTEXT_CHANNEL,
        cwe: "CWE-319",
        severity: loopback ? "LOW" : "HIGH",
        title: "Plaintext gRPC Channel (Java usePlaintext / InsecureChannelCredentials)",
        lineStart: line.number,
        lineEnd: line.number,
        codeSnippet: line.content.trim(),
        target,
        isLoopback: loopback,
        description: `[${GRPC_RULE_IDS.PLAINTEXT_CHANNEL}] (CWE-319) Java gRPC channel enables plaintext transport (\`.usePlaintext()\` or \`InsecureChannelCredentials.create()\`), transmitting RPC calls and credentials unencrypted.${loopback ? " (Loopback target detected; severity lowered to LOW.)" : ""}`,
        remediation: `Use TLS via \`.useTransportSecurity()\` or \`TlsChannelCredentials.create()\`:\n${TLS_EXAMPLES.java}`,
      });
    }

    // 2 & 3. Java ServerBuilder / NettyServerBuilder / Grpc.newServerBuilderForPort
    if (
      /\b(?:Netty)?ServerBuilder\s*\.\s*forPort\s*\(/.test(line.content) ||
      /\bGrpc\s*\.\s*newServerBuilderForPort\s*\(/.test(line.content)
    ) {
      const win = collectCallWindow(lines, i, 10);
      const usesInsecureCreds = /\bInsecureServerCredentials\s*\.\s*create\s*\(/.test(win.text);
      const hasTls =
        !usesInsecureCreds &&
        (/\.\s*useTransportSecurity\s*\(/.test(win.text) ||
          /\.\s*sslContext\s*\(/.test(win.text) ||
          /\bTlsServerCredentials\s*\.\s*create\b/.test(win.text) ||
          /\buseTransportSecurity\s*\(/.test(fileText));
      const hasInterceptor = /\.\s*intercept\s*\(/.test(win.text) || hasServerAuthInFile;
      const loopback = hasLoopbackServerBindInFile(lines, fileText);

      if (!hasTls) {
        findings.push({
          ruleId: GRPC_RULE_IDS.SERVER_NO_TLS,
          cwe: "CWE-319",
          severity: loopback ? "LOW" : "HIGH",
          title: "gRPC Server Configured Without TLS (Java ServerBuilder)",
          lineStart: line.number,
          lineEnd: lines[win.endIndex]!.number,
          codeSnippet: line.content.trim(),
          isLoopback: loopback,
          description: `[${GRPC_RULE_IDS.SERVER_NO_TLS}] (CWE-319) Java gRPC \`ServerBuilder\` does not configure transport security (\`.useTransportSecurity(...)\` or \`TlsServerCredentials\`), leaving inbound RPC traffic unencrypted.`,
          remediation: `Configure TLS with \`.useTransportSecurity(certChain, privateKey)\` or \`TlsServerCredentials\`:\n${TLS_EXAMPLES.java}`,
        });
      }

      if (!hasInterceptor) {
        findings.push({
          ruleId: GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR,
          cwe: "CWE-306",
          severity: loopback ? "LOW" : "MEDIUM",
          title: "gRPC Server Missing Authentication Interceptor (Java ServerBuilder)",
          lineStart: line.number,
          lineEnd: lines[win.endIndex]!.number,
          codeSnippet: line.content.trim(),
          isLoopback: loopback,
          description: `[${GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR}] (CWE-306) Java gRPC \`ServerBuilder\` registers no \`.intercept(...)\` \`ServerInterceptor\` to validate caller identity or tokens.`,
          remediation: `Register a \`ServerInterceptor\` via \`.intercept(new AuthServerInterceptor())\` alongside TLS:\n${TLS_EXAMPLES.java}`,
        });
      }
    }
  }

  return findings;
}

function analyzeNodeGrpc(
  lines: readonly AnalyzedLine[],
  fileText: string,
  varTargets: ReadonlyMap<string, string>,
): GrpcCandidateFinding[] {
  const findings: GrpcCandidateFinding[] = [];
  const isGrpcFile =
    /@grpc\/grpc-js/.test(fileText) ||
    /\brequire\s*\(\s*["']grpc["']\s*\)/.test(fileText) ||
    /\bfrom\s+["']grpc["']/.test(fileText) ||
    /\bServerCredentials\b/.test(fileText) ||
    /\bChannelCredentials\b/.test(fileText);

  if (!isGrpcFile) return findings;

  const hasNodeAuthCheckInFile =
    /\b(?:authInterceptor|authenticationInterceptor|authorize|verifyToken|jwt\.verify)\b/i.test(
      fileText,
    ) || /\bmetadata\s*\.\s*get\s*\(\s*["']authorization["']/i.test(fileText);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.kind !== "added" || isCommentLine(line.content, "node")) continue;

    // 1. Node client plaintext: credentials.createInsecure() / ChannelCredentials.createInsecure()
    if (/\b(?:credentials|ChannelCredentials)\s*\.\s*createInsecure\s*\(/.test(line.content)) {
      const prevContext = lines
        .slice(Math.max(0, i - 3), i + 1)
        .map((l) => l.content)
        .join("\n");
      const target = extractTargetFromContext(line.content, prevContext, varTargets);
      const loopback = isLoopbackTarget(target);
      findings.push({
        ruleId: GRPC_RULE_IDS.PLAINTEXT_CHANNEL,
        cwe: "CWE-319",
        severity: loopback ? "LOW" : "HIGH",
        title: "Plaintext gRPC Client Channel (Node.js createInsecure)",
        lineStart: line.number,
        lineEnd: line.number,
        codeSnippet: line.content.trim(),
        target,
        isLoopback: loopback,
        description: `[${GRPC_RULE_IDS.PLAINTEXT_CHANNEL}] (CWE-319) Node.js gRPC client creates an unencrypted channel using \`credentials.createInsecure()\`, exposing payloads and authorization headers on the wire.${loopback ? " (Loopback target detected; severity lowered to LOW.)" : ""}`,
        remediation: `Use \`grpc.credentials.createSsl(...)\` with trusted CA/mTLS certificates:\n${TLS_EXAMPLES.node}`,
      });
    }

    // 2. Node server without TLS: ServerCredentials.createInsecure()
    if (/\bServerCredentials\s*\.\s*createInsecure\s*\(/.test(line.content)) {
      const prevContext = lines
        .slice(Math.max(0, i - 3), i + 1)
        .map((l) => l.content)
        .join("\n");
      const target = extractTargetFromContext(line.content, prevContext, varTargets);
      const loopback = isLoopbackTarget(target);
      findings.push({
        ruleId: GRPC_RULE_IDS.SERVER_NO_TLS,
        cwe: "CWE-319",
        severity: loopback ? "LOW" : "HIGH",
        title: "gRPC Server Listening Without TLS (Node.js ServerCredentials.createInsecure)",
        lineStart: line.number,
        lineEnd: line.number,
        codeSnippet: line.content.trim(),
        target,
        isLoopback: loopback,
        description: `[${GRPC_RULE_IDS.SERVER_NO_TLS}] (CWE-319) Node.js gRPC server binds with \`ServerCredentials.createInsecure()\`, serving plaintext RPC traffic without TLS encryption.${loopback ? " (Loopback bind detected; severity lowered to LOW.)" : ""}`,
        remediation: `Configure TLS using \`grpc.ServerCredentials.createSsl(...)\`:\n${TLS_EXAMPLES.node}`,
      });
    }

    // 3. Node new Server(...) without auth interceptor / authorization metadata check
    if (/\bnew\s+(?:grpc\s*\.\s*)?Server\s*\(/.test(line.content)) {
      const win = collectCallWindow(lines, i, 4);
      const hasInterceptorsOpt = /\binterceptors\s*:/.test(win.text);
      if (!hasInterceptorsOpt && !hasNodeAuthCheckInFile) {
        const loopback = hasLoopbackServerBindInFile(lines, fileText);
        findings.push({
          ruleId: GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR,
          cwe: "CWE-306",
          severity: loopback ? "LOW" : "MEDIUM",
          title: "gRPC Server Missing Authentication Interceptor (Node.js)",
          lineStart: line.number,
          lineEnd: lines[win.endIndex]!.number,
          codeSnippet: line.content.trim(),
          isLoopback: loopback,
          description: `[${GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR}] (CWE-306) Node.js \`new grpc.Server()\` is created without authentication interceptors or RPC metadata authorization validation.`,
          remediation: `Add a gRPC server auth interceptor (or validate \`call.metadata.get("authorization")\`) and bind with TLS:\n${TLS_EXAMPLES.node}`,
        });
      }
    }
  }

  return findings;
}

/**
 * Evaluates all changed files deterministically for insecure gRPC client channels,
 * servers missing TLS credentials, and servers missing authentication interceptors (#3000).
 */
export function runGrpcSecurityRules(
  fileChanges: readonly FileChange[],
  options: GrpcRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "grpc",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const allowedTargets = options.allowedTargets ?? [];
  const skipLoopback = options.skipLoopback === true || options.loopbackBehavior === "skip";
  const allowTestFiles = options.allowTestFiles === true;

  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    const lang = detectGrpcLanguage(file.filename);
    if (!lang) continue;

    if (allowTestFiles && isGrpcTestFilePath(file.filename)) {
      continue;
    }

    const source = file.patch && file.patch.trim() ? file.patch : file.content;
    if (!source || !source.trim()) continue;
    if (!GRPC_IMPORT_OR_SYMBOL_HINT_RE.test(source)) continue;

    const lines = extractLines(source);
    if (lines.length === 0) continue;

    const fileText = lines.map((l) => l.content).join("\n");
    const varTargets = collectTargetVariableMap(lines);

    let candidates: GrpcCandidateFinding[] = [];
    if (lang === "python") {
      candidates = analyzePythonGrpc(lines, fileText, varTargets);
    } else if (lang === "go") {
      candidates = analyzeGoGrpc(lines, fileText, varTargets);
    } else if (lang === "java") {
      candidates = analyzeJavaGrpc(lines, fileText, varTargets);
    } else {
      candidates = analyzeNodeGrpc(lines, fileText, varTargets);
    }

    for (const item of candidates) {
      if (filter.isRuleDisabled(item.ruleId)) continue;
      if (item.target && isTargetAllowlisted(item.target, allowedTargets)) continue;
      if (skipLoopback && item.isLoopback) continue;

      const dedupKey = `${file.filename}:${item.lineStart}:${item.ruleId}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      const standardFp = computeFingerprint(
        repositoryId,
        file.filename,
        "Misconfig",
        item.codeSnippet,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Misconfig",
        item.codeSnippet,
      );

      findings.push({
        type: "Misconfig",
        severity: item.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic gRPC security rule: ${item.ruleId}`,
        fileLocation: file.filename,
        lineStart: item.lineStart,
        lineEnd: item.lineEnd,
        codeSnippet: item.codeSnippet,
        description: `${item.description}\n\n${item.remediation}`,
        remediation: item.remediation,
        guidance: item.remediation,
        cwe: item.cwe,
        matchedSignatures: [item.ruleId],
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      });
    }
  }

  return findings;
}
