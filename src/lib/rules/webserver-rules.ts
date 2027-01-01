/**
 * Deterministic Nginx & Apache Web Server Configuration Rules (#2999)
 *
 * Inspects committed web server config files (e.g. `nginx.conf`, `conf.d/*.conf`,
 * `sites-enabled/*.conf`, `httpd.conf`, `apache2.conf`, `.htaccess`) plus any
 * files referenced via `include` / `Include` / `IncludeOptional` directives
 * present in the pull request:
 *
 * 1. Directory listing enabled (`SEC_WEBSERVER_DIR_LISTING`, CWE-548)
 * 2. Server version disclosure (`SEC_WEBSERVER_VERSION_DISCLOSURE`, CWE-200)
 * 3. Outdated TLS protocols (`SEC_WEBSERVER_OUTDATED_TLS`, CWE-326)
 * 4. Weak TLS cipher suites (`SEC_WEBSERVER_WEAK_CIPHERS`, CWE-327)
 * 5. Missing security response headers (`SEC_WEBSERVER_MISSING_HEADERS`, CWE-693)
 * 6. Forwarding client IP headers without a trusted-proxy limit (`SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER`, CWE-348)
 *
 * Findings report the file, enclosing configuration block, and a corrected snippet.
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const WEBSERVER_RULE_IDS = {
  DIR_LISTING: "SEC_WEBSERVER_DIR_LISTING",
  VERSION_DISCLOSURE: "SEC_WEBSERVER_VERSION_DISCLOSURE",
  OUTDATED_TLS: "SEC_WEBSERVER_OUTDATED_TLS",
  WEAK_CIPHERS: "SEC_WEBSERVER_WEAK_CIPHERS",
  MISSING_HEADERS: "SEC_WEBSERVER_MISSING_HEADERS",
  UNTRUSTED_PROXY_IP_HEADER: "SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER",
} as const;

export type WebServerRuleId = (typeof WEBSERVER_RULE_IDS)[keyof typeof WEBSERVER_RULE_IDS];

export type WebServerType = "nginx" | "apache";

export interface WebServerRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
  block: string;
}

interface WebServerFindingDetail {
  ruleId: WebServerRuleId;
  server: WebServerType;
  cwe: string;
  severity: Severity;
  fileLocation: string;
  block: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  remediation: string;
  correctedSnippet: string;
}

const NGINX_PATH_RE =
  /(?:^|\/)(?:nginx(?:-[^/]+)?\.conf|nginx\/.*\.conf|(?:conf\.d|sites-available|sites-enabled|snippets|stream\.d)\/[^/]+\.conf)$/i;
const APACHE_PATH_RE =
  /(?:^|\/)(?:httpd(?:-[^/]+)?\.conf|apache2?(?:-[^/]+)?\.conf|\.htaccess|(?:apache2?|httpd)\/.*\.conf|(?:conf-available|conf-enabled|mods-available|mods-enabled|extra|vhosts)\/[^/]+\.conf)$/i;

const NGINX_CONTENT_HINT_RE =
  /\b(?:server_tokens|autoindex|ssl_protocols|ssl_ciphers|proxy_pass|proxy_set_header|set_real_ip_from|real_ip_header)\b|^\s*(?:http|server|location|upstream)\s*\{/m;
const APACHE_CONTENT_HINT_RE =
  /<(?:VirtualHost|Directory|Location|Files|IfModule)\b|\b(?:ServerTokens|ServerSignature|SSLProtocol|SSLCipherSuite|RemoteIPHeader|RemoteIPTrustedProxy|RemoteIPInternalProxy)\b/m;

function normalizePosix(p: string): string {
  return path.posix.normalize(p.replace(/\\/g, "/")).replace(/^\/+/, "");
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function matchGlobPath(candidatePath: string, pattern: string): boolean {
  const normCandidate = normalizePosix(candidatePath);
  const normPattern = normalizePosix(pattern);
  const regexStr = normPattern
    .split("*")
    .map((segment) => segment.split("?").map(escapeRegExp).join("[^/]"))
    .join("[^/]*");
  if (new RegExp(`^${regexStr}$`, "i").test(normCandidate)) {
    return true;
  }
  // Also allow matching relative suffix when config sits in a repo subdirectory (e.g. deploy/nginx/conf.d/site.conf vs include conf.d/*.conf)
  const slashCount = normPattern.split("/").length;
  const candidateSuffix = normCandidate.split("/").slice(-slashCount).join("/");
  return new RegExp(`^${regexStr}$`, "i").test(candidateSuffix);
}

export function classifyWebServerFile(
  filename: string,
  content: string,
  overrideServer?: WebServerType,
): WebServerType | null {
  if (overrideServer) return overrideServer;
  const norm = filename.replace(/\\/g, "/");
  if (APACHE_PATH_RE.test(norm)) return "apache";
  if (NGINX_PATH_RE.test(norm)) return "nginx";

  const ext = path.posix.extname(norm).toLowerCase();
  if (ext === ".conf" || ext === ".htaccess" || ext === ".vhost" || ext === ".inc") {
    if (APACHE_CONTENT_HINT_RE.test(content)) return "apache";
    if (NGINX_CONTENT_HINT_RE.test(content)) return "nginx";
  }

  return null;
}

function extractSourceText(file: FileChange): string {
  if (file.content && file.content.trim()) {
    return file.content;
  }
  if (!file.patch || !file.patch.trim()) return "";
  const isDiff =
    file.patch.includes("@@") &&
    (file.patch.includes("\n+") || file.patch.startsWith("+") || file.patch.includes("--- "));
  if (!isDiff) return file.patch;
  try {
    const parsed = parseUnifiedPatch(file.patch);
    if (parsed.lines.length > 0) {
      return parsed.lines.map((l) => l.content).join("\n");
    }
  } catch {
    // Fall back to raw patch
  }
  return file.patch;
}

function extractNginxIncludes(filePath: string, text: string): string[] {
  const dir = path.posix.dirname(normalizePosix(filePath));
  const includes: string[] = [];
  const re = /^\s*include\s+([^;#\r\n]+?)\s*;/gim;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const rawTarget = m[1]!.trim().replace(/^["']|["']$/g, "");
    if (!rawTarget) continue;
    const resolved =
      rawTarget.startsWith("/") || dir === "."
        ? normalizePosix(rawTarget)
        : normalizePosix(`${dir}/${rawTarget}`);
    includes.push(rawTarget, resolved);
  }
  return includes;
}

function extractApacheIncludes(filePath: string, text: string): string[] {
  const dir = path.posix.dirname(normalizePosix(filePath));
  const includes: string[] = [];
  const re = /^\s*Include(?:Optional)?\s+([^#\r\n]+)$/gim;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const rawTarget = m[1]!.trim().replace(/^["']|["']$/g, "");
    if (!rawTarget) continue;
    const resolved =
      rawTarget.startsWith("/") || dir === "."
        ? normalizePosix(rawTarget)
        : normalizePosix(`${dir}/${rawTarget}`);
    includes.push(rawTarget, resolved);
  }
  return includes;
}

function parseNginxLines(source: string): AnalyzedLine[] {
  const rawLines = extractLinesRaw(source);
  const stack: string[] = [];
  const out: AnalyzedLine[] = [];

  for (const item of rawLines) {
    const trimmed = item.content.trim();
    const commentIdx = trimmed.indexOf("#");
    const withoutComment = (commentIdx >= 0 ? trimmed.slice(0, commentIdx) : trimmed).trim();
    const currentBlock = stack.length > 0 ? stack.join(" > ") : "top-level";

    out.push({
      ...item,
      block: currentBlock,
    });

    if (withoutComment) {
      const hasOpen = withoutComment.includes("{");
      const hasClose = withoutComment.includes("}");
      if (withoutComment.endsWith("{")) {
        const header = withoutComment.slice(0, -1).trim();
        if (header && !/[{};#]/.test(header)) {
          stack.push(header);
        }
      } else if (hasOpen || hasClose) {
        let opens = 0;
        let closes = 0;
        for (let k = 0; k < withoutComment.length; k++) {
          const ch = withoutComment[k];
          if (ch === "{") opens++;
          else if (ch === "}") closes++;
        }
        if (opens > closes) {
          stack.push(withoutComment.split("{")[0]!.trim() || "block");
        }
        for (let c = 0; c < closes - opens; c++) {
          stack.pop();
        }
      }
    }
  }

  return out;
}

function parseApacheLines(source: string): AnalyzedLine[] {
  const rawLines = extractLinesRaw(source);
  const stack: string[] = [];
  const out: AnalyzedLine[] = [];

  for (const item of rawLines) {
    const trimmed = item.content.trim();
    const closeMatch = /^<\/\s*([A-Za-z0-9_-]+)\s*>/.exec(trimmed);
    if (closeMatch && stack.length > 0) {
      stack.pop();
    }

    const currentBlock = stack.length > 0 ? stack.join(" > ") : "top-level";
    out.push({
      ...item,
      block: currentBlock,
    });

    const openMatch = /^<(?!\/)([A-Za-z0-9_-]+(?:\s+[^>\r\n]+)?)>/.exec(trimmed);
    if (openMatch && !trimmed.includes(`</${openMatch[1]!.split(/\s+/)[0]}>`)) {
      stack.push(`<${openMatch[1]!.trim()}>`);
    }
  }

  return out;
}

function extractLinesRaw(
  source: string,
): Array<{ number: number; content: string; kind: "added" | "context" }> {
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

function isCommentLine(trimmed: string): boolean {
  return !trimmed || trimmed.startsWith("#");
}

function isWeakCipherToken(token: string): boolean {
  const clean = token.trim().replace(/^["']|["']$/g, "");
  if (!clean || clean.startsWith("!") || clean.startsWith("-")) {
    return false;
  }
  const upper = clean.toUpperCase();
  return (
    /^(?:RC4|DES|3DES|DES-CBC3|MD5|EXP|EXPORT|NULL|ANULL|ENULL|ADH|AECDH|SEED|IDEA|MEDIUM|LOW|SSLv2|SSLv3)$/.test(
      upper,
    ) || /(?:_RC4_|_DES_|_3DES|-RC4|-DES|-3DES|-MD5)/i.test(upper)
  );
}

function isCipherStringWeak(cipherList: string): boolean {
  const tokens = cipherList
    .split(/[:\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  if (tokens.some((t) => isWeakCipherToken(t))) {
    return true;
  }

  const upperTokens = tokens.map((t) => t.toUpperCase());
  if (
    upperTokens.includes("ALL") &&
    !(upperTokens.includes("!ANULL") && upperTokens.includes("!ENULL"))
  ) {
    return true;
  }
  return false;
}

function isWildcardTrustedRange(value: string): boolean {
  const normalized = value.trim().replace(/^["']|["';]+$/g, "");
  return (
    normalized === "0.0.0.0/0" ||
    normalized === "::/0" ||
    normalized === "*" ||
    normalized === "all" ||
    normalized === "any"
  );
}

function findPrimaryBlockLine(lines: readonly AnalyzedLine[], server: WebServerType): AnalyzedLine {
  const preferred =
    server === "nginx"
      ? lines.find((l) => /^\s*(?:server|http)\s*\{/.test(l.content))
      : lines.find((l) => /^\s*<(?:VirtualHost|IfModule)\b/i.test(l.content));
  return preferred ?? lines.find((l) => !isCommentLine(l.content.trim())) ?? lines[0]!;
}

function hasNginxTlsConfig(text: string, includePort443: boolean): boolean {
  if (/\b(?:ssl_certificate|ssl_protocols)\b/i.test(text)) {
    return true;
  }
  const targetRe = includePort443 ? /(?:443|ssl)\b/i : /ssl\b/i;
  const listenRe = /\blisten\s+/gi;
  let match: RegExpExecArray | null;
  while ((match = listenRe.exec(text)) !== null) {
    const start = match.index + match[0].length;
    const semi = text.indexOf(";", start);
    const args = semi === -1 ? text.slice(start) : text.slice(start, semi);
    if (targetRe.test(args)) {
      return true;
    }
  }
  return false;
}

function hasApacheTlsConfig(text: string): boolean {
  if (/\b(?:SSLEngine\s+on|SSLProtocol)\b/i.test(text)) {
    return true;
  }
  const vhostRe = /\b<VirtualHost\s+/gi;
  let match: RegExpExecArray | null;
  while ((match = vhostRe.exec(text)) !== null) {
    const start = match.index + match[0].length;
    const gt = text.indexOf(">", start);
    if (gt === -1) continue;
    const hostSpec = text.slice(start, gt);
    if (hostSpec.endsWith(":443") && !/[*:]/.test(hostSpec.slice(0, -4))) {
      return true;
    }
  }
  return false;
}

function analyzeNginxConfig(
  filename: string,
  lines: readonly AnalyzedLine[],
  mergedScopeText: string,
  includeParentLabel?: string,
): WebServerFindingDetail[] {
  const findings: WebServerFindingDetail[] = [];
  const fileText = lines.map((l) => l.content).join("\n");
  const effectiveText = mergedScopeText || fileText;
  const blockLabel = (block: string) =>
    block === "top-level" && includeParentLabel
      ? `top-level (included via ${includeParentLabel})`
      : block;

  let sawExplicitServerTokens = false;

  for (const line of lines) {
    if (line.kind !== "added") continue;
    const trimmed = line.content.trim();
    if (isCommentLine(trimmed)) continue;

    // 1. Directory listing enabled: autoindex on;
    if (/^\s*autoindex\s+on\s*;/i.test(line.content)) {
      findings.push({
        ruleId: WEBSERVER_RULE_IDS.DIR_LISTING,
        server: "nginx",
        cwe: "CWE-548",
        severity: "MEDIUM",
        fileLocation: filename,
        block: blockLabel(line.block),
        lineStart: line.number,
        lineEnd: line.number,
        snippet: trimmed,
        description: `Directory listing is enabled (\`autoindex on;\`) in \`${filename}\` block \`${blockLabel(line.block)}\`, exposing filesystem layout and unlinked files.`,
        correctedSnippet: "autoindex off;",
        remediation: `Disable Nginx directory listing in \`${filename}\` (${blockLabel(line.block)}):\n\`\`\`nginx\nautoindex off;\n\`\`\``,
      });
    }

    // 2a. Explicit server_tokens on;
    if (/^\s*server_tokens\s+on\s*;/i.test(line.content)) {
      sawExplicitServerTokens = true;
      findings.push({
        ruleId: WEBSERVER_RULE_IDS.VERSION_DISCLOSURE,
        server: "nginx",
        cwe: "CWE-200",
        severity: "MEDIUM",
        fileLocation: filename,
        block: blockLabel(line.block),
        lineStart: line.number,
        lineEnd: line.number,
        snippet: trimmed,
        description: `Nginx exposes exact server version headers and error page footers (\`server_tokens on;\`) in \`${filename}\` block \`${blockLabel(line.block)}\`.`,
        correctedSnippet: "server_tokens off;",
        remediation: `Suppress server version banners in \`${filename}\` (${blockLabel(line.block)}):\n\`\`\`nginx\nserver_tokens off;\n\`\`\``,
      });
    }

    // 3. Outdated TLS protocols: SSLv2, SSLv3, TLSv1, TLSv1.1
    const sslProtoMatch = /^\s*ssl_protocols\s+([^;#\r\n]+?)\s*;/i.exec(line.content);
    if (sslProtoMatch) {
      const protoValue = sslProtoMatch[1]!;
      const tokens = protoValue.split(/\s+/).map((t) => t.trim());
      const weakProtos = tokens.filter((t) => /^(?:SSLv2|SSLv3|TLSv1|TLSv1\.1)$/i.test(t));
      if (weakProtos.length > 0) {
        findings.push({
          ruleId: WEBSERVER_RULE_IDS.OUTDATED_TLS,
          server: "nginx",
          cwe: "CWE-326",
          severity: "HIGH",
          fileLocation: filename,
          block: blockLabel(line.block),
          lineStart: line.number,
          lineEnd: line.number,
          snippet: trimmed,
          description: `Outdated TLS protocol(s) (${weakProtos.join(", ")}) enabled via \`ssl_protocols\` in \`${filename}\` block \`${blockLabel(line.block)}\`.`,
          correctedSnippet: "ssl_protocols TLSv1.2 TLSv1.3;",
          remediation: `Restrict Nginx TLS to modern versions in \`${filename}\` (${blockLabel(line.block)}):\n\`\`\`nginx\nssl_protocols TLSv1.2 TLSv1.3;\n\`\`\``,
        });
      }
    }

    // 4. Weak cipher lists
    const cipherMatch = /^\s*ssl_ciphers\s+([^;#\r\n]+?)\s*;/i.exec(line.content);
    if (cipherMatch && isCipherStringWeak(cipherMatch[1]!)) {
      findings.push({
        ruleId: WEBSERVER_RULE_IDS.WEAK_CIPHERS,
        server: "nginx",
        cwe: "CWE-327",
        severity: "HIGH",
        fileLocation: filename,
        block: blockLabel(line.block),
        lineStart: line.number,
        lineEnd: line.number,
        snippet: trimmed,
        description: `Weak or deprecated TLS cipher suite configured via \`ssl_ciphers\` in \`${filename}\` block \`${blockLabel(line.block)}\`.`,
        correctedSnippet:
          "ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384';\nssl_prefer_server_ciphers on;",
        remediation: `Configure strong AEAD-only TLS ciphers in \`${filename}\` (${blockLabel(line.block)}):\n\`\`\`nginx\nssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384';\nssl_prefer_server_ciphers on;\n\`\`\``,
      });
    }
  }

  // 2b. Primary http/server config omitting server_tokens off;
  const isPrimaryServerConfig =
    /^\s*(?:http|server)\s*\{/m.test(fileText) && /\blisten\s+/i.test(fileText);
  if (
    isPrimaryServerConfig &&
    !sawExplicitServerTokens &&
    !/^\s*server_tokens\s+off\s*;/im.test(effectiveText)
  ) {
    const anchor = findPrimaryBlockLine(lines, "nginx");
    findings.push({
      ruleId: WEBSERVER_RULE_IDS.VERSION_DISCLOSURE,
      server: "nginx",
      cwe: "CWE-200",
      severity: "MEDIUM",
      fileLocation: filename,
      block: blockLabel(anchor.block),
      lineStart: anchor.number,
      lineEnd: anchor.number,
      snippet: anchor.content.trim(),
      description: `Nginx config \`${filename}\` (${blockLabel(anchor.block)}) does not set \`server_tokens off;\`, allowing server version disclosure by default.`,
      correctedSnippet: "server_tokens off;",
      remediation: `Disable Nginx version disclosure in \`${filename}\` (${blockLabel(anchor.block)}):\n\`\`\`nginx\nserver_tokens off;\n\`\`\``,
    });
  }

  // 5. Missing security headers on primary server/TLS config
  const hasServerOrTlsBlock = isPrimaryServerConfig || hasNginxTlsConfig(fileText, false);
  if (hasServerOrTlsBlock) {
    const hasNosniff = /add_header\s+["']?X-Content-Type-Options["']?\s+["']?nosniff/i.test(
      effectiveText,
    );
    const hasFrameGuard =
      /add_header\s+["']?X-Frame-Options["']?/i.test(effectiveText) ||
      /frame-ancestors/i.test(effectiveText);
    const usesTls = hasNginxTlsConfig(effectiveText, true);
    const hasHsts = /add_header\s+["']?Strict-Transport-Security["']?/i.test(effectiveText);

    const missing: string[] = [];
    if (!hasNosniff) missing.push("X-Content-Type-Options");
    if (!hasFrameGuard) missing.push("X-Frame-Options");
    if (usesTls && !hasHsts) missing.push("Strict-Transport-Security");

    if (missing.length > 0) {
      const anchor = findPrimaryBlockLine(lines, "nginx");
      const corrected = [
        'add_header X-Content-Type-Options "nosniff" always;',
        'add_header X-Frame-Options "DENY" always;',
        ...(usesTls
          ? ['add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;']
          : []),
      ].join("\n");
      findings.push({
        ruleId: WEBSERVER_RULE_IDS.MISSING_HEADERS,
        server: "nginx",
        cwe: "CWE-693",
        severity: "MEDIUM",
        fileLocation: filename,
        block: blockLabel(anchor.block),
        lineStart: anchor.number,
        lineEnd: anchor.number,
        snippet: anchor.content.trim(),
        description: `Nginx config \`${filename}\` block \`${blockLabel(anchor.block)}\` is missing security response header(s): ${missing.join(", ")}.`,
        correctedSnippet: corrected,
        remediation: `Add standard security headers in \`${filename}\` (${blockLabel(anchor.block)}):\n\`\`\`nginx\n${corrected}\n\`\`\``,
      });
    }
  }

  // 6. Proxy forwarding client IP headers without a trusted-proxy limit
  const realIpSets = Array.from(
    effectiveText.matchAll(/^\s*set_real_ip_from\s+([^;#\r\n]+?)\s*;/gim),
  ).map((m) => m[1]!.trim());
  const hasBoundedTrustedProxy =
    realIpSets.some((val) => !isWildcardTrustedRange(val)) ||
    (/^\s*allow\s+(?!all\b)[^;]+;/im.test(effectiveText) &&
      /^\s*deny\s+all\s*;/im.test(effectiveText));
  const hasWildcardRealIp = realIpSets.some((val) => isWildcardTrustedRange(val));

  const realIpHeaderLine = lines.find(
    (l) =>
      l.kind === "added" &&
      !isCommentLine(l.content.trim()) &&
      /^\s*real_ip_header\s+/i.test(l.content),
  );
  const proxyForwardedIpLine = lines.find(
    (l) =>
      l.kind === "added" &&
      !isCommentLine(l.content.trim()) &&
      (/^\s*proxy_set_header\s+(?:X-Forwarded-For|X-Real-IP|True-Client-IP|CF-Connecting-IP)\s+\$http_/i.test(
        l.content,
      ) ||
        (/^\s*proxy_set_header\s+(?:X-Forwarded-For|X-Real-IP)\b/i.test(l.content) &&
          !hasBoundedTrustedProxy &&
          !/\$remote_addr\b/.test(l.content))),
  );
  const proxyIpAnchor =
    (hasWildcardRealIp ? realIpHeaderLine : undefined) ??
    (realIpHeaderLine && !hasBoundedTrustedProxy ? realIpHeaderLine : undefined) ??
    proxyForwardedIpLine;

  if (
    proxyIpAnchor &&
    (hasWildcardRealIp || !hasBoundedTrustedProxy || /\$http_/.test(proxyIpAnchor.content))
  ) {
    const corrected = [
      "set_real_ip_from 10.0.0.0/8;",
      "real_ip_header X-Forwarded-For;",
      "real_ip_recursive on;",
      "proxy_set_header X-Forwarded-For $remote_addr;",
    ].join("\n");
    findings.push({
      ruleId: WEBSERVER_RULE_IDS.UNTRUSTED_PROXY_IP_HEADER,
      server: "nginx",
      cwe: "CWE-348",
      severity: "HIGH",
      fileLocation: filename,
      block: blockLabel(proxyIpAnchor.block),
      lineStart: proxyIpAnchor.number,
      lineEnd: proxyIpAnchor.number,
      snippet: proxyIpAnchor.content.trim(),
      description: `Nginx trusts or forwards client IP headers in \`${filename}\` block \`${blockLabel(proxyIpAnchor.block)}\` without restricting \`set_real_ip_from\` to trusted proxy CIDRs (or forwards raw \`$http_*\` client headers), allowing IP spoofing.`,
      correctedSnippet: corrected,
      remediation: `Restrict trusted upstream proxies via \`set_real_ip_from\` and avoid forwarding unverified \`$http_*\` headers in \`${filename}\` (${blockLabel(proxyIpAnchor.block)}):\n\`\`\`nginx\n${corrected}\n\`\`\``,
    });
  }

  return findings;
}

function analyzeApacheConfig(
  filename: string,
  lines: readonly AnalyzedLine[],
  mergedScopeText: string,
  includeParentLabel?: string,
): WebServerFindingDetail[] {
  const findings: WebServerFindingDetail[] = [];
  const fileText = lines.map((l) => l.content).join("\n");
  const effectiveText = mergedScopeText || fileText;
  const blockLabel = (block: string) =>
    block === "top-level" && includeParentLabel
      ? `top-level (included via ${includeParentLabel})`
      : block;

  let sawExplicitServerTokens = false;

  for (const line of lines) {
    if (line.kind !== "added") continue;
    const trimmed = line.content.trim();
    if (isCommentLine(trimmed)) continue;

    // 1. Directory listing: Options +Indexes, Options Indexes, Options All (without -Indexes)
    const optionsMatch = /^\s*Options\s+([^#\r\n]+)/i.exec(line.content);
    if (optionsMatch) {
      const tokens = optionsMatch[1]!.trim().split(/\s+/);
      const enablesIndexes = tokens.some((t) => /^\+?Indexes$/i.test(t) || /^\+?All$/i.test(t));
      const disablesIndexes = tokens.some((t) => /^-Indexes$/i.test(t));
      if (enablesIndexes && !disablesIndexes) {
        findings.push({
          ruleId: WEBSERVER_RULE_IDS.DIR_LISTING,
          server: "apache",
          cwe: "CWE-548",
          severity: "MEDIUM",
          fileLocation: filename,
          block: blockLabel(line.block),
          lineStart: line.number,
          lineEnd: line.number,
          snippet: trimmed,
          description: `Directory listing is enabled (\`${trimmed}\`) in \`${filename}\` block \`${blockLabel(line.block)}\`, exposing directory contents to visitors.`,
          correctedSnippet: "Options -Indexes +FollowSymLinks",
          remediation: `Disable directory indexing in \`${filename}\` (${blockLabel(line.block)}):\n\`\`\`apache\nOptions -Indexes +FollowSymLinks\n\`\`\``,
        });
      }
    }

    // 2a. Explicit version disclosure: ServerTokens != Prod/ProductOnly OR ServerSignature On/EMail
    const stMatch = /^\s*ServerTokens\s+([A-Za-z]+)/i.exec(line.content);
    const sigMatch = /^\s*ServerSignature\s+([A-Za-z]+)/i.exec(line.content);
    if (
      (stMatch && !/^(?:Prod|ProductOnly)$/i.test(stMatch[1]!)) ||
      (sigMatch && !/^Off$/i.test(sigMatch[1]!))
    ) {
      if (stMatch) sawExplicitServerTokens = true;
      findings.push({
        ruleId: WEBSERVER_RULE_IDS.VERSION_DISCLOSURE,
        server: "apache",
        cwe: "CWE-200",
        severity: "MEDIUM",
        fileLocation: filename,
        block: blockLabel(line.block),
        lineStart: line.number,
        lineEnd: line.number,
        snippet: trimmed,
        description: `Apache server version/module details are disclosed (\`${trimmed}\`) in \`${filename}\` block \`${blockLabel(line.block)}\`.`,
        correctedSnippet: "ServerTokens Prod\nServerSignature Off",
        remediation: `Minimize server banner exposure in \`${filename}\` (${blockLabel(line.block)}):\n\`\`\`apache\nServerTokens Prod\nServerSignature Off\n\`\`\``,
      });
    } else if (stMatch) {
      sawExplicitServerTokens = true;
    }

    // 3. Outdated TLS protocols in Apache SSLProtocol
    const sslProtoMatch = /^\s*SSLProtocol\s+([^#\r\n]+)/i.exec(line.content);
    if (sslProtoMatch) {
      const tokens = sslProtoMatch[1]!
        .trim()
        .split(/\s+/)
        .map((t) => t.trim());
      const hasInsecureEnable = tokens.some((t) => /^\+?(?:SSLv2|SSLv3|TLSv1|TLSv1\.1)$/i.test(t));
      const usesAllWithoutDisablingLegacy =
        tokens.some((t) => /^\+?all$/i.test(t)) &&
        !(
          tokens.some((t) => /^-SSLv3$/i.test(t)) &&
          tokens.some((t) => /^-TLSv1$/i.test(t)) &&
          tokens.some((t) => /^-TLSv1\.1$/i.test(t))
        );
      if (hasInsecureEnable || usesAllWithoutDisablingLegacy) {
        findings.push({
          ruleId: WEBSERVER_RULE_IDS.OUTDATED_TLS,
          server: "apache",
          cwe: "CWE-326",
          severity: "HIGH",
          fileLocation: filename,
          block: blockLabel(line.block),
          lineStart: line.number,
          lineEnd: line.number,
          snippet: trimmed,
          description: `Outdated SSL/TLS protocols are permitted via \`${trimmed}\` in \`${filename}\` block \`${blockLabel(line.block)}\`.`,
          correctedSnippet: "SSLProtocol -all +TLSv1.2 +TLSv1.3",
          remediation: `Allow only TLSv1.2 and TLSv1.3 in \`${filename}\` (${blockLabel(line.block)}):\n\`\`\`apache\nSSLProtocol -all +TLSv1.2 +TLSv1.3\n\`\`\``,
        });
      }
    }

    // 4. Weak cipher lists in Apache SSLCipherSuite
    const cipherMatch = /^\s*SSLCipherSuite\s+([^#\r\n]+)/i.exec(line.content);
    if (cipherMatch && isCipherStringWeak(cipherMatch[1]!)) {
      findings.push({
        ruleId: WEBSERVER_RULE_IDS.WEAK_CIPHERS,
        server: "apache",
        cwe: "CWE-327",
        severity: "HIGH",
        fileLocation: filename,
        block: blockLabel(line.block),
        lineStart: line.number,
        lineEnd: line.number,
        snippet: trimmed,
        description: `Weak or legacy cipher suite permitted via \`SSLCipherSuite\` in \`${filename}\` block \`${blockLabel(line.block)}\`.`,
        correctedSnippet:
          "SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384\nSSLHonorCipherOrder on",
        remediation: `Restrict \`SSLCipherSuite\` to strong AEAD ciphers in \`${filename}\` (${blockLabel(line.block)}):\n\`\`\`apache\nSSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384\nSSLHonorCipherOrder on\n\`\`\``,
      });
    }
  }

  // 2b. Primary Apache config omitting ServerTokens Prod / ServerSignature Off
  const isPrimaryServerConfig =
    /<VirtualHost\b/i.test(fileText) || /(?:httpd|apache2)\.conf$/i.test(filename);
  if (
    isPrimaryServerConfig &&
    !sawExplicitServerTokens &&
    (!/^\s*ServerTokens\s+(?:Prod|ProductOnly)\b/im.test(effectiveText) ||
      !/^\s*ServerSignature\s+Off\b/im.test(effectiveText))
  ) {
    const anchor = findPrimaryBlockLine(lines, "apache");
    findings.push({
      ruleId: WEBSERVER_RULE_IDS.VERSION_DISCLOSURE,
      server: "apache",
      cwe: "CWE-200",
      severity: "MEDIUM",
      fileLocation: filename,
      block: blockLabel(anchor.block),
      lineStart: anchor.number,
      lineEnd: anchor.number,
      snippet: anchor.content.trim(),
      description: `Apache config \`${filename}\` (${blockLabel(anchor.block)}) does not enforce \`ServerTokens Prod\` and \`ServerSignature Off\`, exposing version banners by default.`,
      correctedSnippet: "ServerTokens Prod\nServerSignature Off",
      remediation: `Suppress Apache version banners in \`${filename}\` (${blockLabel(anchor.block)}):\n\`\`\`apache\nServerTokens Prod\nServerSignature Off\n\`\`\``,
    });
  }

  // 5. Missing security headers on primary vhost / TLS config
  const hasVhostOrTlsBlock =
    isPrimaryServerConfig || /\b(?:SSLEngine\s+on|SSLProtocol|SSLCipherSuite)\b/i.test(fileText);
  if (hasVhostOrTlsBlock) {
    const hasNosniff = /Header\s+(?:always\s+)?set\s+X-Content-Type-Options\s+["']?nosniff/i.test(
      effectiveText,
    );
    const hasFrameGuard =
      /Header\s+(?:always\s+)?set\s+X-Frame-Options/i.test(effectiveText) ||
      /frame-ancestors/i.test(effectiveText);
    const usesTls = hasApacheTlsConfig(effectiveText);
    const hasHsts = /Header\s+(?:always\s+)?set\s+Strict-Transport-Security/i.test(effectiveText);

    const missing: string[] = [];
    if (!hasNosniff) missing.push("X-Content-Type-Options");
    if (!hasFrameGuard) missing.push("X-Frame-Options");
    if (usesTls && !hasHsts) missing.push("Strict-Transport-Security");

    if (missing.length > 0) {
      const anchor = findPrimaryBlockLine(lines, "apache");
      const corrected = [
        'Header always set X-Content-Type-Options "nosniff"',
        'Header always set X-Frame-Options "DENY"',
        ...(usesTls
          ? ['Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"']
          : []),
      ].join("\n");
      findings.push({
        ruleId: WEBSERVER_RULE_IDS.MISSING_HEADERS,
        server: "apache",
        cwe: "CWE-693",
        severity: "MEDIUM",
        fileLocation: filename,
        block: blockLabel(anchor.block),
        lineStart: anchor.number,
        lineEnd: anchor.number,
        snippet: anchor.content.trim(),
        description: `Apache config \`${filename}\` block \`${blockLabel(anchor.block)}\` is missing security response header(s): ${missing.join(", ")}.`,
        correctedSnippet: corrected,
        remediation: `Configure security response headers in \`${filename}\` (${blockLabel(anchor.block)}):\n\`\`\`apache\n${corrected}\n\`\`\``,
      });
    }
  }

  // 6. Proxy / RemoteIP forwarding without trusted-proxy limit
  const trustedProxySpecs = Array.from(
    effectiveText.matchAll(
      /^\s*(?:RemoteIPTrustedProxy|RemoteIPInternalProxy|Require\s+ip)\s+([^#\r\n]+)/gim,
    ),
  ).map((m) => m[1]!.trim());
  const hasBoundedTrustedProxy = trustedProxySpecs.some((v) => !isWildcardTrustedRange(v));
  const hasWildcardTrustedProxy = trustedProxySpecs.some((v) => isWildcardTrustedRange(v));

  const remoteIpLine = lines.find(
    (l) =>
      l.kind === "added" &&
      !isCommentLine(l.content.trim()) &&
      /^\s*RemoteIPHeader\s+/i.test(l.content),
  );
  const proxyForwardedIpLine = lines.find(
    (l) =>
      l.kind === "added" &&
      !isCommentLine(l.content.trim()) &&
      /^\s*RequestHeader\s+(?:set|append|merge)\s+(?:X-Forwarded-For|X-Real-IP|True-Client-IP|CF-Connecting-IP)\b/i.test(
        l.content,
      ),
  );
  const proxyAnchor = remoteIpLine ?? proxyForwardedIpLine;

  if (proxyAnchor && (hasWildcardTrustedProxy || !hasBoundedTrustedProxy)) {
    const corrected = [
      "RemoteIPHeader X-Forwarded-For",
      "RemoteIPTrustedProxy 10.0.0.0/8 172.16.0.0/12",
    ].join("\n");
    findings.push({
      ruleId: WEBSERVER_RULE_IDS.UNTRUSTED_PROXY_IP_HEADER,
      server: "apache",
      cwe: "CWE-348",
      severity: "HIGH",
      fileLocation: filename,
      block: blockLabel(proxyAnchor.block),
      lineStart: proxyAnchor.number,
      lineEnd: proxyAnchor.number,
      snippet: proxyAnchor.content.trim(),
      description: `Apache trusts or forwards client IP headers in \`${filename}\` block \`${blockLabel(proxyAnchor.block)}\` without a bounded \`RemoteIPTrustedProxy\` / \`RemoteIPInternalProxy\` allowlist, enabling client IP spoofing.`,
      correctedSnippet: corrected,
      remediation: `Restrict trusted upstream proxies in \`${filename}\` (${blockLabel(proxyAnchor.block)}):\n\`\`\`apache\n${corrected}\n\`\`\``,
    });
  }

  return findings;
}

/**
 * Evaluates nginx and Apache configs (plus any included config snippets present
 * in the pull request) for risky web server settings (#2999).
 */
export function runWebServerConfigRules(
  fileChanges: readonly FileChange[],
  options: WebServerRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "webserver",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";

  // Pass 1: discover direct web server configs and collect `include`/`Include` patterns
  const fileTexts = new Map<string, string>();
  const directType = new Map<string, WebServerType>();
  const includeParents = new Map<string, { server: WebServerType; parentFile: string }>();
  const includeChildrenByParent = new Map<string, string[]>();

  for (const file of fileChanges) {
    const text = extractSourceText(file);
    fileTexts.set(file.filename, text);
    const detected = classifyWebServerFile(file.filename, text);
    if (detected) {
      directType.set(file.filename, detected);
    }
  }

  for (const [parentFile, server] of directType.entries()) {
    const text = fileTexts.get(parentFile) ?? "";
    const patterns =
      server === "nginx"
        ? extractNginxIncludes(parentFile, text)
        : extractApacheIncludes(parentFile, text);

    if (patterns.length === 0) continue;

    for (const candidate of fileChanges) {
      if (candidate.filename === parentFile) continue;
      if (patterns.some((pat) => matchGlobPath(candidate.filename, pat))) {
        includeParents.set(candidate.filename, {
          server,
          parentFile: path.posix.basename(parentFile),
        });
        const list = includeChildrenByParent.get(parentFile) ?? [];
        list.push(fileTexts.get(candidate.filename) ?? "");
        includeChildrenByParent.set(parentFile, list);
      }
    }
  }

  // Pass 2: analyze every direct web server file and every included PR file
  const rawFindings: WebServerFindingDetail[] = [];
  for (const file of fileChanges) {
    const text = fileTexts.get(file.filename) ?? "";
    if (!text.trim()) continue;

    const includeInfo = includeParents.get(file.filename);
    const server = classifyWebServerFile(file.filename, text, includeInfo?.server);
    if (!server) continue;

    const childTexts = includeChildrenByParent.get(file.filename) ?? [];
    const mergedScopeText = [text, ...childTexts].join("\n");
    const source = file.patch && file.patch.trim() ? file.patch : text;

    if (server === "nginx") {
      const lines = parseNginxLines(source);
      rawFindings.push(
        ...analyzeNginxConfig(file.filename, lines, mergedScopeText, includeInfo?.parentFile),
      );
    } else {
      const lines = parseApacheLines(source);
      rawFindings.push(
        ...analyzeApacheConfig(file.filename, lines, mergedScopeText, includeInfo?.parentFile),
      );
    }
  }

  const results: ScanFinding[] = [];
  const seen = new Set<string>();

  for (const item of rawFindings) {
    if (filter.isRuleDisabled(item.ruleId)) continue;

    const dedupKey = `${item.fileLocation}:${item.lineStart}:${item.ruleId}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);

    const standardFp = computeFingerprint(
      repositoryId,
      item.fileLocation,
      "Misconfig",
      `${item.ruleId}:${item.snippet}`,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      item.fileLocation,
      "Misconfig",
      `${item.ruleId}:${item.snippet}`,
    );

    results.push({
      type: "Misconfig",
      severity: item.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic ${item.server} web server rule: ${item.ruleId}`,
      fileLocation: item.fileLocation,
      lineStart: item.lineStart,
      lineEnd: item.lineEnd,
      codeSnippet: item.snippet,
      description: `[${item.ruleId}] (${item.cwe}) ${item.description}\n\n${item.remediation}`,
      remediation: item.remediation,
      guidance: item.remediation,
      cwe: item.cwe,
      matchedSignatures: [item.ruleId],
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
    });
  }

  return results;
}
